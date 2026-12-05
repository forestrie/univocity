// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LogState, PublishGrant} from "@univocity/interfaces/types.sol";
import {
    boundedHeightAndLastLeaf,
    verifyInclusionAtSize as _verifyInclusionAtSize,
    verifyBoundedInclusionStorage
} from "@univocity/algorithms/includedRoot.sol";
import {committingPeakIndex} from "@univocity/algorithms/peaks.sol";
import {leafValue} from "@univocity/algorithms/leafValue.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";

/// @notice The grant's leaf at node index `mmrIndex`, read from calldata:
///    the -01 leaf (leafValue) over the grant's inner hash, its
///    entry-digest (protocol ADR-0072 D1, D3). The contract keeps
///    grantIDTimestampBe in calldata and writes the ts-leaf-data
///    0x01 ‖ grantIDTimestampBe itself. LibLeafEncoding.leafCommitment is
///    the memory copy for scripts and tests; it encodes any log ids, so
///    tests can build the leaf of a grant the contract refuses.
///    Reverts GrantLogIdNotCanonical (see _grantInnerHash).
function _leafCommitment(
    uint64 mmrIndex,
    bytes8 grantIDTimestampBe,
    PublishGrant calldata g
) pure returns (bytes32) {
    return leafValue(
        mmrIndex, grantIDTimestampBe, _asPureInner(_grantInnerHash)(g)
    );
}

/// @notice The grant's inner hash, sha256(logId ‖ grant ‖ maxHeight ‖
///    minGrowth ‖ ownerLogId ‖ grantData), as abi.encodePacked lays it
///    out (LibLeafEncoding.innerPreimage). The preimage is written past
///    the free memory pointer, without moving it, and handed to the
///    SHA-256 precompile, so it allocates nothing.
///    Reverts GrantLogIdNotCanonical when logId or ownerLogId has a
///    non-zero high 16 bytes: a log id is its UUID in the low half
///    (protocol ADR-0076, amending ADR-0072 D3). Every grant leaf the
///    contract builds comes through here, so a preimage can never begin
///    d2 84, as a statement's data-hash input does.
/// @dev view only because the compiler counts any staticcall from
///    assembly as a state read; the precompile reads no state. Each field
///    is read through Solidity, so its calldata is validated as before.
function _grantInnerHash(PublishGrant calldata g)
    view
    returns (bytes32 inner)
{
    bytes32 logId = g.logId;
    if (uint256(logId) >> 128 != 0) {
        revert IUnivocityErrors.GrantLogIdNotCanonical(logId);
    }
    bytes32 ownerLogId = g.ownerLogId;
    if (uint256(ownerLogId) >> 128 != 0) {
        revert IUnivocityErrors.GrantLogIdNotCanonical(ownerLogId);
    }
    uint256 grant = g.grant;
    uint64 maxHeight = g.maxHeight;
    uint64 minGrowth = g.minGrowth;
    bytes calldata grantData = g.grantData;
    assembly ("memory-safe") {
        let m := mload(0x40)
        mstore(m, logId)
        mstore(add(m, 32), grant)
        mstore(add(m, 64), shl(192, maxHeight))
        mstore(add(m, 72), shl(192, minGrowth))
        mstore(add(m, 80), ownerLogId)
        calldatacopy(add(m, 112), grantData.offset, grantData.length)
        if iszero(
            staticcall(gas(), 0x02, m, add(112, grantData.length), 0x00, 0x20)
        ) {
            revert(0, 0)
        }
        inner := mload(0x00)
    }
}

/// @notice _grantInnerHash as the pure function it is (see its @dev).
function _asPureInner(function(PublishGrant calldata) view returns (bytes32) f)
    pure
    returns (function(PublishGrant calldata) pure returns (bytes32) g)
{
    assembly ("memory-safe") {
        g := f
    }
}

library LibLogState {
    /// @notice Accumulator slot of the peak that commits MMR node `index` in
    ///    the complete MMR(size): the peak whose tree holds the node. The
    ///    one formula behind both committing-peak readers, found in one pass
    ///    over the peaks by committingPeakIndex.
    /// @param index Zero-based MMR index of the node; index < size.
    /// @param size Number of nodes in the complete MMR; size > 0.
    /// @return Index into the accumulator of the committing peak.
    function committingPeakSlot(uint256 index, uint256 size)
        internal
        pure
        returns (uint256)
    {
        return committingPeakIndex(index, size);
    }

    /// @notice Storage variant: the anchored size and the peak committing
    ///    node `index`, read without copying the accumulator to memory.
    /// @param log The log's stored state.
    /// @param index Zero-based MMR index of the node.
    /// @return size The log's anchored size; 0 for an uninitialised log.
    /// @return peak The committing peak; zero when index >= size.
    function committingPeakStorage(LogState storage log, uint256 index)
        internal
        view
        returns (uint64 size, bytes32 peak)
    {
        size = log.size;
        if (index >= size) return (size, bytes32(0));
        uint256 slot = committingPeakSlot(index, size);
        if (slot < log.accumulator.length) peak = log.accumulator[slot];
    }

    /// @notice Memory variant of committingPeakStorage, for a state fetched
    ///    through logState.
    /// @param log The log's state.
    /// @param index Zero-based MMR index of the node.
    /// @return size The log's anchored size; 0 for an uninitialised log.
    /// @return peak The committing peak; zero when index >= size.
    function committingPeak(LogState memory log, uint256 index)
        internal
        pure
        returns (uint64 size, bytes32 peak)
    {
        size = log.size;
        if (index >= size) return (size, bytes32(0));
        uint256 slot = committingPeakSlot(index, size);
        if (slot < log.accumulator.length) peak = log.accumulator[slot];
    }

    /// @notice Leaf inclusion at the log's anchored size, accepting a path
    ///    built at a later size (includedRoot.verifyInclusionAtSize).
    function verifyInclusionAtAnchored(
        LogState memory log,
        uint256 index,
        bytes32 leaf,
        bytes32[] calldata proof
    ) internal pure returns (bool) {
        if (log.size == 0) return false;
        return
            _verifyInclusionAtSize(
                index, leaf, proof, log.accumulator, log.size
            );
    }

    /// @notice Grant leaf inclusion against the log's stored accumulator
    ///    and size, read from storage (proofLengthRootStorage; no full
    ///    accumulator copy to memory).
    function verifyGrantInclusionStorage(
        LogState storage log,
        PublishGrant calldata publishGrant,
        bytes8 grantIDTimestampBe,
        uint64 index,
        bytes32[] calldata proof
    ) internal view returns (bool) {
        // The 62 bound and the refusal of index 2^64 - 1 come first, so
        // neither costs the leaf's hashes nor surfaces as a Panic. Its
        // height and leaf index are the walk's, so it runs once.
        (uint256 g, uint256 leafIndex) =
            boundedHeightAndLastLeaf(index, proof.length);
        bytes32 leafCommitment =
            _leafCommitment(index, grantIDTimestampBe, publishGrant);
        return verifyBoundedInclusionStorage(
            index,
            g,
            leafIndex,
            leafCommitment,
            proof,
            log.accumulator,
            log.size
        );
    }
}

