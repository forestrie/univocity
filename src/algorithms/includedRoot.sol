// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Computes the implied MMR root from a node hash and inclusion proof.
// Implements the included_root algorithm from
// draft-ietf-scitt-receipts-mmr-profile-01 section 6, with the bound of
// its section 6.1 step 2 (protocol ADR-0072 D10.4): every single-path
// entry point here (includedRoot and the verifyInclusion family) refuses
// index_height(index) + len(path) > 62, and the index 2^64 - 1, with
// PathTooLong before it walks or reads a peak. includedRootByLeafIndex
// is unbounded: the consistency fold shares it (D10.9).
// For a valid COSE receipt of inclusion, the returned root can be used as the
// detached payload to verify the receipt's signature.
// VerifyInclusion follows go-merklelog/mmr/verify.go: proven root must equal
// the single peak that commits the leaf (determined by proof length).

import {
    bitLength,
    indexHeight,
    hashPosPair64
} from "@univocity/algorithms/binUtils.sol";
import {
    peaksBitmapComplete,
    leafCount,
    peakIndex
} from "@univocity/algorithms/peaks.sol";
import {MAX_INCLUDED_PATH_HEIGHT} from "@univocity/algorithms/constants.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";

/// @notice Verify that a node is included in the MMR committed to by
///    accumulator (with non-empty proof). Matches go-merklelog/mmr
///    VerifyInclusion: peak chosen by PeakIndex(LeafCount(mmrSize),
///    len(proof)); root compared to that peak.
/// @param leafMMRIndex Zero-based MMR index of the leaf.
/// @param nodeHash Hash of the node whose inclusion is proven.
/// @param proof Sibling hashes on the path to the peak (calldata).
/// @param accumulator Peak hashes for MMR(mmrSize-1), same order as peaks().
/// @param mmrSize Number of nodes in the MMR (last index + 1).
/// @return True if includedRoot matches the committing peak. Proof may be
///    empty (e.g. first leaf in single-peak MMR); pass the caller's path
///    from calldata. Reverts PathTooLong past the 62 bound.
function verifyInclusion(
    uint256 leafMMRIndex,
    bytes32 nodeHash,
    bytes32[] calldata proof,
    bytes32[] memory accumulator,
    uint256 mmrSize
) pure returns (bool) {
    (uint256 g, uint256 leafIndex) =
        boundedHeightAndLastLeaf(leafMMRIndex, proof.length);
    if (mmrSize == 0) return false;

    bytes32 root = proofLengthRoot(accumulator, mmrSize, proof.length);
    if (root == bytes32(0)) return false;

    return root
        == includedRootByLeafIndex(leafMMRIndex, g, leafIndex, nodeHash, proof);
}

/// @notice Length of the path from node `index` to the peak that commits it
///    in MMR(mmrSize), for a node of any height, leaf or interior.
/// @dev mmrSize must be complete, as an anchored size always is, and index
///    below it; other inputs are outside the domain and may revert. Leaf e
///    of a log of L leaves has its committing peak at height
///    bitLength(e ^ L) - 1, the highest bit where the two differ, and every
///    leaf beneath a node shares the node's peak, so the path is that
///    height less the node's own. Work is linear in the bit length: two
///    passes of peaksBitmapComplete, and the height of an interior node.
/// @param index Zero-based MMR index of the node; index < mmrSize.
/// @param mmrSize Number of nodes in the complete MMR.
/// @return Number of siblings from `index` to its committing peak.
function committingPathLength(uint256 index, uint256 mmrSize)
    pure
    returns (uint256)
{
    (uint256 g, uint256 e) = heightAndLastLeaf(index);
    (uint256 leaves,) = peaksBitmapComplete(mmrSize);
    return bitLength(e ^ leaves) - 1 - g;
}

/// @notice Verify that a leaf is included in MMR(mmrSize) with a path that
///    may have been built at a later size (the witness-age rule).
/// @dev MMR nodes never change once written, so a path built at any later
///    size starts with the path to the leaf's committing peak at mmrSize.
///    Only that prefix is used; the rest is ignored. A path shorter than
///    the prefix (built at an earlier size whose peak has since merged) is
///    refused. Leaves only: verifyInclusion picks the committing peak by
///    path length, which is right only for height-0 nodes.
/// @param leafMMRIndex Zero-based MMR index of the leaf.
/// @param leafHash Hash of the leaf.
/// @param proof Sibling hashes from the leaf, at mmrSize or any later size.
/// @param accumulator Peak hashes for MMR(mmrSize), as peaks() orders them.
/// @param mmrSize Number of nodes in the anchored MMR.
/// @return True if the trimmed path proves the leaf against its peak.
///    Reverts PathTooLong when the path as presented, before trimming,
///    passes the 62 bound.
function verifyInclusionAtSize(
    uint256 leafMMRIndex,
    bytes32 leafHash,
    bytes32[] calldata proof,
    bytes32[] memory accumulator,
    uint256 mmrSize
) pure returns (bool) {
    (uint256 g,) = boundedHeightAndLastLeaf(leafMMRIndex, proof.length);
    if (leafMMRIndex >= mmrSize) return false;
    if (g != 0) return false;
    uint256 n = committingPathLength(leafMMRIndex, mmrSize);
    if (proof.length < n) return false;
    return
        verifyInclusion(
            leafMMRIndex, leafHash, proof[:n], accumulator, mmrSize
        );
}

/// @notice Single-peak variant of verifyInclusionAtSize: the caller supplies
///    the one accumulator peak that commits the leaf at mmrSize, so the
///    whole accumulator is never needed (see LibLogState.committingPeak).
/// @dev Same witness-age rule and path trimming as verifyInclusionAtSize,
///    in work linear in the path length (at most 63 steps): two passes of
///    peaksBitmapComplete, then includedRootByLeafIndex. Leaf e of a log of L
///    leaves has its committing peak at height bitLength(e ^ L) - 1, the
///    highest bit where the two differ, and for a leaf that height is the
///    committing path length. The caller must take `peak` from the
///    anchored state for the same mmrSize.
/// @param leafMMRIndex Zero-based MMR index of the leaf.
/// @param leafHash Hash of the leaf.
/// @param proof Sibling hashes from the leaf, at mmrSize or any later size.
/// @param peak The peak committing the leaf in MMR(mmrSize).
/// @param mmrSize Number of nodes in the anchored MMR; an incomplete size,
///    which no anchored size is, is refused.
/// @return True if the trimmed path proves the leaf against `peak`.
///    Reverts PathTooLong when the path as presented, before trimming,
///    passes the 62 bound.
function verifyInclusionAtPeak(
    uint256 leafMMRIndex,
    bytes32 leafHash,
    bytes32[] calldata proof,
    bytes32 peak,
    uint256 mmrSize
) pure returns (bool) {
    // A leaf's MMR index is the size of the complete MMR before it, so the
    // leaf count at that size is the leaf's index, and its height is 0. No
    // interior node's index is a complete size.
    (uint256 g, uint256 leafIndex) =
        boundedHeightAndLastLeaf(leafMMRIndex, proof.length);
    if (leafMMRIndex >= mmrSize) return false;
    if (g != 0) return false;
    (uint256 leaves, bool complete) = peaksBitmapComplete(mmrSize);
    if (!complete) return false;
    // Both sizes are complete and leafMMRIndex < mmrSize, so leafIndex <
    // leaves and their xor is not zero.
    uint256 n = bitLength(leafIndex ^ leaves) - 1;
    if (proof.length < n) return false;
    if (peak == bytes32(0)) return false;
    return includedRootByLeafIndex(
        leafMMRIndex, 0, leafIndex, leafHash, proof[:n]
    ) == peak;
}

/// @notice Height of node `i`, and the index among the leaves of the last
///    leaf beneath it: what includedRootByLeafIndex needs to walk from the
///    node.
/// @dev peaksBitmapComplete(i) counts the leaves of the largest complete
///    MMR among the i nodes before node `i`. For a leaf those nodes are a
///    complete MMR, so the count is the leaf's own index. A node of height
///    g >= 1 is preceded by its two child subtrees, which hold all 2^g of
///    its leaves, but only the node merges them, so the largest complete
///    MMR holds all but the last and the count is the last one's index.
///    Only an interior node, whose size is not complete, pays for
///    indexHeight.
/// @param i Zero-based MMR index of the node.
/// @return g Height of the node: 0 for a leaf.
/// @return leafIndex Zero-based index of the last leaf beneath the node;
///    for a leaf, its own index.
function heightAndLastLeaf(uint256 i)
    pure
    returns (uint256 g, uint256 leafIndex)
{
    bool isLeaf;
    (leafIndex, isLeaf) = peaksBitmapComplete(i);
    if (!isLeaf) g = indexHeight(i);
}

/// @notice heightAndLastLeaf for a single inclusion path from an untrusted
///    source, after the bound of draft -01 section 6.1 step 2 (protocol
///    ADR-0072 D10.4): it reverts PathTooLong when index_height(i) +
///    pathLength exceeds 62, and for any i from 2^64 - 1 up, which has no
///    64-bit position (as go-merklelog's IncludedRootChecked). Every node
///    value commits its position, so a path past the bound could not reach
///    a peak anyway; the revert names the refusal.
/// @dev Within the bound every node the walk reaches has an index below
///    2^64 - 2, so its uint64 position casts cannot truncate.
/// @param i Zero-based MMR index of the node.
/// @param pathLength Number of siblings in the path, as presented.
/// @return g Height of the node: 0 for a leaf.
/// @return leafIndex Zero-based index of the last leaf beneath the node.
function boundedHeightAndLastLeaf(uint256 i, uint256 pathLength)
    pure
    returns (uint256 g, uint256 leafIndex)
{
    if (i >= type(uint64).max) revert IUnivocityErrors.PathTooLong();
    (g, leafIndex) = heightAndLastLeaf(i);
    if (g + pathLength > MAX_INCLUDED_PATH_HEIGHT) {
        revert IUnivocityErrors.PathTooLong();
    }
}

/// @notice includedRoot from a node of known height, reading each step's
///    direction from one bit of the index of a leaf beneath the node
///    instead of from node heights.
/// @dev Every leaf beneath a node of height g shares the node's bits from
///    g up. Bit k of such a leaf's index is set when the ancestor at height
///    k is a right child, whose parent is the next index, and clear when it
///    is a left child, whose parent is 2^(k+1) further on. Constant work and
///    one hash per sibling; includedRoot derives g and a leaf index for any
///    node, then runs this walk, and the consistency fold
///    (consistentRootsForSizes) knows both for each origin peak.
///    Nothing here checks that g is the height of mmrIndex or that
///    leafIndex lies beneath it: the caller derives both. Walks the whole
///    path, so the caller trims it.
/// @param mmrIndex Zero-based MMR index of the node the path starts from.
/// @param g Height of that node: 0 for a leaf.
/// @param leafIndex Zero-based index, among the leaves, of any leaf beneath
///    the node; bits below g are not read. For a leaf, its own index, as
///    peaksBitmapComplete(mmrIndex) returns it.
/// @param nodeHash Hash of the node.
/// @param path Sibling hashes from the node up.
/// @return root The root the path implies; nodeHash for an empty path.
function includedRootByLeafIndex(
    uint256 mmrIndex,
    uint256 g,
    uint256 leafIndex,
    bytes32 nodeHash,
    bytes32[] calldata path
) pure returns (bytes32 root) {
    root = nodeHash;
    for (uint256 j = 0; j < path.length; j++) {
        if ((leafIndex >> g) & 1 == 1) {
            mmrIndex = mmrIndex + 1;
            // forge-lint: disable-next-line(unsafe-typecast)
            root = hashPosPair64(uint64(mmrIndex + 1), path[j], root);
        } else {
            // forge-lint: disable-next-line(incorrect-shift)
            mmrIndex = mmrIndex + (2 << g);
            // forge-lint: disable-next-line(unsafe-typecast)
            root = hashPosPair64(uint64(mmrIndex + 1), root, path[j]);
        }
        // Unchecked: g grows by one per sibling, far below 2^256.
        unchecked {
            g++;
        }
    }
}

/// @notice Storage variant of verifyInclusion; reads peak from storage via
///    proofLengthRootStorage (no full accumulator copy to memory). Reverts
///    PathTooLong past the 62 bound.
function verifyInclusionStorage(
    uint256 leafMMRIndex,
    bytes32 nodeHash,
    bytes32[] calldata proof,
    bytes32[] storage accumulator,
    uint256 mmrSize
) view returns (bool) {
    (uint256 g, uint256 leafIndex) =
        boundedHeightAndLastLeaf(leafMMRIndex, proof.length);
    return verifyBoundedInclusionStorage(
        leafMMRIndex, g, leafIndex, nodeHash, proof, accumulator, mmrSize
    );
}

/// @notice verifyInclusionStorage for a caller that has already run the
///    62 bound: `g` and `leafIndex` are what boundedHeightAndLastLeaf
///    returned for leafMMRIndex and this proof, so the bound is not run
///    twice.
function verifyBoundedInclusionStorage(
    uint256 leafMMRIndex,
    uint256 g,
    uint256 leafIndex,
    bytes32 nodeHash,
    bytes32[] calldata proof,
    bytes32[] storage accumulator,
    uint256 mmrSize
) view returns (bool) {
    if (mmrSize == 0) return false;

    bytes32 root = proofLengthRootStorage(accumulator, mmrSize, proof.length);
    if (root == bytes32(0)) return false;

    return root
        == includedRootByLeafIndex(leafMMRIndex, g, leafIndex, nodeHash, proof);
}

/// @notice Returns the peak hash that commits a proof of the given length
///    (PeakIndex(LeafCount(mmrSize), proofLength)). Used by verifyInclusion.
/// @return The committing peak, or bytes32(0) if peak index out of range.
function proofLengthRoot(
    bytes32[] memory accumulator,
    uint256 mmrSize,
    uint256 proofLength
) pure returns (bytes32) {
    uint256 lc = leafCount(mmrSize);
    uint256 ipeak = peakIndex(lc, proofLength);

    if (ipeak >= accumulator.length) return bytes32(0);

    return accumulator[ipeak];
}

/// @notice Storage variant of proofLengthRoot; reads peak from storage
///    (no accumulator copy to memory).
function proofLengthRootStorage(
    bytes32[] storage accumulator,
    uint256 mmrSize,
    uint256 proofLength
) view returns (bytes32) {
    uint256 lc = leafCount(mmrSize);
    uint256 ipeak = peakIndex(lc, proofLength);

    if (ipeak >= accumulator.length) return bytes32(0);

    return accumulator[ipeak];
}

/// @notice Computes the MMR root implied by the inclusion proof for a node.
/// @dev Traverses the proof path from the node at index `i` up to the root,
///    hashing with each sibling along the way, for a node of any height,
///    leaf or interior. Work is linear in the path length: one pass of
///    peaksBitmapComplete gives the index of the last leaf beneath the
///    node, and the node's height if it is not a leaf (heightAndLastLeaf),
///    then includedRootByLeafIndex reads each step's direction from one
///    bit of that index. Proof is calldata to avoid a copy when called
///    from verifyInclusion.
/// @param i The zero-based MMR index where `nodeHash` is located.
/// @param nodeHash The hash of the node whose inclusion is being proven.
/// @param proof The sibling hashes required to produce the root from nodeHash.
/// @return root The root hash produced by applying the proof to nodeHash.
///    If proof is empty, returns nodeHash unchanged. Reverts PathTooLong
///    past the 62 bound (boundedHeightAndLastLeaf).
function includedRoot(uint256 i, bytes32 nodeHash, bytes32[] calldata proof)
    pure
    returns (bytes32 root)
{
    (uint256 g, uint256 leafIndex) = boundedHeightAndLastLeaf(i, proof.length);
    return includedRootByLeafIndex(i, g, leafIndex, nodeHash, proof);
}
