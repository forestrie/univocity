// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {
    includedRoot,
    verifyInclusion,
    verifyInclusionAtPeak,
    verifyInclusionAtSize,
    verifyInclusionStorage
} from "@univocity/algorithms/includedRoot.sol";
import {mmrSizeForLeafCount} from "@univocity/algorithms/peaks.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";
import {MmrProfile01Vectors} from "../fixtures/MmrProfile01Vectors.sol";

/// @notice Each inclusion entry point, with calldata paths.
contract PathBoundHarness {
    bytes32[] internal stored;

    function root(uint256 i, bytes32 node, bytes32[] calldata path)
        external
        pure
        returns (bytes32)
    {
        return includedRoot(i, node, path);
    }

    function verify(
        uint256 i,
        bytes32 node,
        bytes32[] calldata path,
        bytes32[] memory acc,
        uint256 size
    ) external pure returns (bool) {
        return verifyInclusion(i, node, path, acc, size);
    }

    function atSize(
        uint256 i,
        bytes32 node,
        bytes32[] calldata path,
        bytes32[] memory acc,
        uint256 size
    ) external pure returns (bool) {
        return verifyInclusionAtSize(i, node, path, acc, size);
    }

    function atPeak(
        uint256 i,
        bytes32 node,
        bytes32[] calldata path,
        bytes32 peak,
        uint256 size
    ) external pure returns (bool) {
        return verifyInclusionAtPeak(i, node, path, peak, size);
    }

    function storageVerify(
        uint256 i,
        bytes32 node,
        bytes32[] calldata path,
        bytes32[] calldata acc,
        uint256 size
    ) external returns (bool) {
        delete stored;
        for (uint256 k = 0; k < acc.length; k++) {
            stored.push(acc[k]);
        }
        return verifyInclusionStorage(i, node, path, stored, size);
    }
}

/// @notice The 62 bound on single-path inclusion (protocol ADR-0072
///    D10.4): every inclusion entry point refuses index_height(index) +
///    len(path) > 62 as path_too_long (PathTooLong) before it walks or
///    reads a peak, and refuses the index 2^64 - 1, which has no 64-bit
///    position, the same way. Rows from the protocol's path_bounds vectors.
contract PathBoundTest is Test {
    PathBoundHarness internal h;

    /// @dev Every path_bounds row's path ends at height 62 or 63; a peak of
    ///    height 62 is the whole MMR of 2^62 leaves.
    uint256 internal constant SIZE_62 = (uint256(1) << 63) - 1;

    function setUp() public {
        h = new PathBoundHarness();
    }

    function test_pathBounds_includedRoot() public {
        MmrProfile01Vectors.PathBoundVector[] memory rows =
            MmrProfile01Vectors.pathBounds();
        assertGt(rows.length, 0);
        for (uint256 i = 0; i < rows.length; i++) {
            MmrProfile01Vectors.PathBoundVector memory r = rows[i];
            if (r.accept) {
                assertEq(h.root(r.index, r.node, r.path), r.root, r.name);
            } else {
                assertEq(r.reason, "path_too_long", r.name);
                vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
                h.root(r.index, r.node, r.path);
            }
        }
    }

    function test_pathBounds_verifyInclusion() public {
        MmrProfile01Vectors.PathBoundVector[] memory rows =
            MmrProfile01Vectors.pathBounds();
        for (uint256 i = 0; i < rows.length; i++) {
            MmrProfile01Vectors.PathBoundVector memory r = rows[i];
            bytes32[] memory acc = new bytes32[](1);
            acc[0] = r.accept ? r.root : keccak256("peak");
            if (r.accept) {
                // verifyInclusion picks the peak by path length, which is
                // right for leaves only: the interior row walks, and fails.
                bool leaf = r.index == 0;
                assertEq(h.verify(r.index, r.node, r.path, acc, SIZE_62), leaf);
                assertEq(
                    h.storageVerify(r.index, r.node, r.path, acc, SIZE_62),
                    leaf
                );
            } else {
                vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
                h.verify(r.index, r.node, r.path, acc, SIZE_62);
                vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
                h.storageVerify(r.index, r.node, r.path, acc, SIZE_62);
            }
        }
    }

    /// @notice The witness-age entry points bound the path as presented,
    ///    before trimming it to the anchored size.
    function test_pathBounds_atSizeAndAtPeak() public {
        MmrProfile01Vectors.PathBoundVector[] memory rows =
            MmrProfile01Vectors.pathBounds();
        for (uint256 i = 0; i < rows.length; i++) {
            MmrProfile01Vectors.PathBoundVector memory r = rows[i];
            bytes32[] memory acc = new bytes32[](1);
            acc[0] = r.accept ? r.root : keccak256("peak");
            if (r.accept) {
                // Leaf rows prove; an interior row is not a leaf.
                bool leaf = r.index == 0;
                assertEq(h.atSize(r.index, r.node, r.path, acc, SIZE_62), leaf);
                assertEq(
                    h.atPeak(r.index, r.node, r.path, acc[0], SIZE_62), leaf
                );
            } else {
                vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
                h.atSize(r.index, r.node, r.path, acc, SIZE_62);
                vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
                h.atPeak(r.index, r.node, r.path, acc[0], SIZE_62);
            }
        }
    }

    /// @notice A path built at a later size is trimmed, but one longer than
    ///    any MMR of 64-bit positions holds is refused first: a leaf with
    ///    63 siblings, against an anchored MMR of one leaf.
    function test_witnessAgePath_overBound_refused() public {
        bytes32[] memory path = new bytes32[](63);
        bytes32[] memory acc = new bytes32[](1);
        acc[0] = keccak256("leaf");
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        h.atSize(0, acc[0], path, acc, 1);
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        h.atPeak(0, acc[0], path, acc[0], 1);
    }

    /// @notice The index 2^64 - 1 has no 64-bit position, so it is refused
    ///    as path_too_long even with an empty path; so is every larger
    ///    index. 2^64 - 2 is the height-63 peak of MMR(2^64 - 1), past the
    ///    bound too. The last leaf below it is inside the bound.
    function test_topIndex_refused() public {
        bytes32[] memory path;
        bytes32[] memory acc = new bytes32[](1);
        bytes32 node = keccak256("node");
        acc[0] = node;
        uint256[2] memory refused =
            [uint256(type(uint64).max), uint256(1) << 64];
        for (uint256 k = 0; k < refused.length; k++) {
            uint256 i = refused[k];
            vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
            h.root(i, node, path);
            vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
            h.verify(i, node, path, acc, SIZE_62);
            vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
            h.storageVerify(i, node, path, acc, SIZE_62);
            vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
            h.atSize(i, node, path, acc, SIZE_62);
            vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
            h.atPeak(i, node, path, node, SIZE_62);
        }
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        h.root(type(uint64).max - 1, node, path);
        uint256 lastLeaf = mmrSizeForLeafCount((uint256(1) << 63) - 1);
        assertEq(h.root(lastLeaf, node, path), node);
    }

    /// @notice The bound sits at 62 exactly: a height-0 node with 62
    ///    siblings walks, with 63 it is refused, whatever the hashes.
    function testFuzz_bound_isIndexHeightPlusPathLength(uint8 extra) public {
        uint256 len = 62 + (uint256(extra) % 4);
        bytes32[] memory path = new bytes32[](len);
        if (len <= 62) {
            h.root(0, bytes32(0), path);
        } else {
            vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
            h.root(0, bytes32(0), path);
        }
        assertEq(mmrSizeForLeafCount(uint256(1) << 62), SIZE_62);
    }
}
