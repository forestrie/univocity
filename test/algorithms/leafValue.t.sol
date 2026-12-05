// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {leafValue} from "@univocity/algorithms/leafValue.sol";
import {LibLeafEncoding} from "@univocity/algorithms/lib/LibLeafEncoding.sol";
import {PublishGrant} from "@univocity/interfaces/types.sol";
import {MmrProfile01Vectors} from "../fixtures/MmrProfile01Vectors.sol";

/// @notice The draft -01 leaf every univocity leaf builder writes:
///    sha256(0x00 ‖ be8(mmrIndex + 1) ‖ sha256(0x01 ‖ idtimestamp) ‖
///    entry-digest) (protocol ADR-0072 D1), against the protocol's
///    vectors.
contract LeafValueTest is Test {
    function test_leafValue_matchesVectors() public pure {
        MmrProfile01Vectors.LeafValueVector[] memory rows =
            MmrProfile01Vectors.leafValues();
        assertGt(rows.length, 0);
        for (uint256 i = 0; i < rows.length; i++) {
            MmrProfile01Vectors.LeafValueVector memory r = rows[i];
            assertEq(
                leafValue(r.mmrIndex, r.idtimestamp, r.entryDigest),
                r.leaf,
                r.name
            );
        }
    }

    /// @notice A grant's entry-digest is its inner hash (D3), and its
    ///    leaf is the -01 leaf over it at the grant's node index.
    function test_grantLeaf_matchesVectors() public pure {
        MmrProfile01Vectors.GrantLeafVector[] memory rows =
            MmrProfile01Vectors.grantLeaves();
        assertGt(rows.length, 0);
        for (uint256 i = 0; i < rows.length; i++) {
            MmrProfile01Vectors.GrantLeafVector memory r = rows[i];
            PublishGrant memory g = PublishGrant({
                logId: r.logId,
                grant: r.grant,
                request: 0,
                maxHeight: r.maxHeight,
                minGrowth: r.minGrowth,
                ownerLogId: r.ownerLogId,
                grantData: r.grantData
            });
            assertEq(sha256(LibLeafEncoding.innerPreimage(g)), r.inner, r.name);
            assertEq(
                LibLeafEncoding.leafCommitment(r.mmrIndex, r.idtimestamp, g),
                r.leaf,
                r.name
            );
        }
    }

    /// @notice The same grant at another node index is another leaf: the
    ///    leaf binds its position.
    function test_grantLeaf_bindsPosition() public pure {
        MmrProfile01Vectors.GrantLeafVector memory r =
            MmrProfile01Vectors.grantLeaves()[0];
        PublishGrant memory g = PublishGrant({
            logId: r.logId,
            grant: r.grant,
            request: 0,
            maxHeight: r.maxHeight,
            minGrowth: r.minGrowth,
            ownerLogId: r.ownerLogId,
            grantData: r.grantData
        });
        assertTrue(
            LibLeafEncoding.leafCommitment(r.mmrIndex + 1, r.idtimestamp, g)
                != r.leaf
        );
    }
}
