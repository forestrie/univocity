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
    return sha256(
        abi.encodePacked(
            bytes1(0x00),
            mmrIndex + 1,
            sha256(abi.encodePacked(bytes1(0x01), idtimestamp)),
            entryDigest
        )
    );
}
