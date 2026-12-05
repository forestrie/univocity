// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice The leaf every univocity leaf builder commits, draft -01's
///    leaf_value (draft-ietf-scitt-receipts-mmr-profile-01 section 4.3)
///    with the ts-leaf-data of protocol ADR-0072 D1:
///      ts-leaf-data = 0x01 ‖ idtimestamp (9 bytes, never empty)
///      leaf = sha256(0x00 ‖ be8(mmrIndex + 1) ‖ sha256(ts-leaf-data)
///             ‖ entryDigest)
///    The leaf binds its one-based position, so a leaf proves the node at
///    its index whatever the length of its path.
/// @dev mmrIndex + 1 is checked: the index 2^64 - 1 has no 64-bit
///    position and reverts rather than wrapping. Inclusion entry points
///    refuse it first, as path_too_long (includedRoot.sol).
/// @param mmrIndex Node index the leaf is stored at, never its leaf
///    ordinal.
/// @param idtimestamp The entry's idtimestamp, 8 bytes big-endian.
/// @param entryDigest The entry-digest: a grant's inner hash (ADR-0072
///    D3), a statement's data-hash (D2).
/// @return The leaf value.
function leafValue(uint64 mmrIndex, bytes8 idtimestamp, bytes32 entryDigest)
    pure
    returns (bytes32)
{
    return _asPure(_leafValue)(mmrIndex, idtimestamp, entryDigest);
}

/// @notice leafValue's two hashes. Each preimage is written past the free
///    memory pointer, without moving it, and handed to the SHA-256
///    precompile (address 2), so a leaf allocates nothing.
/// @dev The idtimestamp mask is defensive: dirty low bits land after
///    byte 9 of the preimage, which the precompile call never hashes, so
///    no test can observe its removal. The mmrIndex mask is observable.
/// @dev view only because the compiler counts any staticcall from
///    assembly as a state read; the precompile reads no state. The index
///    2^64 - 1 reverts Panic(0x11), as the checked mmrIndex + 1 did.
function _leafValue(uint64 mmrIndex, bytes8 idtimestamp, bytes32 entryDigest)
    view
    returns (bytes32 leaf)
{
    assembly ("memory-safe") {
        let pos := add(and(mmrIndex, 0xffffffffffffffff), 1)
        if shr(64, pos) {
            mstore(0, shl(224, 0x4e487b71))
            mstore(4, 0x11)
            revert(0, 0x24)
        }
        let m := mload(0x40)
        // ts-leaf-data: 0x01 ‖ idtimestamp, 9 bytes.
        mstore(m, or(shl(248, 1), shr(8, and(idtimestamp, shl(192, not(0))))))
        if iszero(staticcall(gas(), 0x02, m, 9, 0x00, 0x20)) {
            revert(0, 0)
        }
        // 0x00 ‖ be8(mmrIndex + 1) ‖ sha256(ts-leaf-data) ‖ entryDigest.
        mstore(m, shl(184, pos))
        mstore(add(m, 9), mload(0x00))
        mstore(add(m, 41), entryDigest)
        if iszero(staticcall(gas(), 0x02, m, 73, 0x00, 0x20)) {
            revert(0, 0)
        }
        leaf := mload(0x00)
    }
}

/// @notice _leafValue as the pure function it is (see its @dev).
function _asPure(function(uint64, bytes8, bytes32) view returns (bytes32) f)
    pure
    returns (function(uint64, bytes8, bytes32) pure returns (bytes32) g)
{
    assembly ("memory-safe") {
        g := f
    }
}
