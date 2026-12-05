// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Bounds tests (maxHeight, minGrowth, grant exhausted). Split from
///   Univocity.t.sol per test/checkpoints/README.md.

import "./UnivocityTestHelper.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";
import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {
    ConsistencyReceipt,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";

contract UnivocityBoundsTest is UnivocityTestHelper {
    function setUp() public override {
        super.setUp();
        univocity = _deployUnivocityKS256();
        _publishBootstrapAndSecondCheckpoint();
    }

    /// @notice Grant with maxHeight=1 reverts when second checkpoint would
    ///    exceed it.
    function test_publishCheckpoint_revertsWhenSizeWouldExceedMaxHeight()
        public
    {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        bytes32 logId = bytes32(uint256(keccak256("other-target")) >> 128);
        PublishGrant memory g0 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, g0);
        ConsistencyReceipt memory consistency0 =
            _buildConsistencyReceipt(_toAcc(leaf0));
        fresh.publishCheckpoint(
            consistency0, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g0
        );

        PublishGrant memory g1 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        ConsistencyReceipt memory consistency1 = _buildConsistencyReceipt1To3(
            leaf0,
            _leafCommitment(
                1,
                IDTIMESTAMP_TEST,
                _publishGrant(
                    logId,
                    GRANT_DATA,
                    GC_DATA_LOG,
                    1,
                    0,
                    AUTHORITY_LOG_ID,
                    abi.encodePacked(KS256_SIGNER)
                )
            )
        );
        fresh.publishCheckpoint(
            consistency1, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g1
        );

        PublishGrant memory grantEnd1 = _publishGrant(
            logId,
            GRANT_DATA,
            GC_DATA_LOG,
            1,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf1 = _leafCommitment(1, IDTIMESTAMP_TEST, grantEnd1);
        bytes32 firstAuthorityLeaf = _leafCommitment(0, IDTIMESTAMP_AUTH, g0);
        bytes32[] memory pathForRoi = _path1(firstAuthorityLeaf);
        _publishFirstToTestLogWithGrant(
            fresh, keccak256("peak1"), logId, grantEnd1, leaf1, pathForRoi
        );

        ConsistencyReceipt memory consistency1to3 =
            _buildConsistencyReceipt1To3(keccak256("peak1"), leaf1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.MaxHeightExceeded.selector,
                uint64(3),
                uint64(1)
            )
        );
        fresh.publishCheckpoint(
            consistency1to3,
            _buildPaymentInclusionProof(1, pathForRoi),
            IDTIMESTAMP_TEST,
            grantEnd1
        );
    }

    function test_publishCheckpoint_revertsWhenSizeExceedsReceiptMaxHeight()
        public
    {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        PublishGrant memory g0 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, g0);
        ConsistencyReceipt memory consistency0 =
            _buildConsistencyReceipt(_toAcc(leaf0));
        fresh.publishCheckpoint(
            consistency0, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g0
        );
        PublishGrant memory g1 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            1,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        ConsistencyReceipt memory consistency1to3 =
            _buildConsistencyReceipt1To3(leaf0, authorityLeaf1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.MaxHeightExceeded.selector,
                uint64(3),
                uint64(1)
            )
        );
        fresh.publishCheckpoint(
            consistency1to3, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g1
        );
    }

    /// @notice Rule 4: Grant requires minGrowth; publishing with too small an
    ///    increase reverts.
    function test_rule4_minGrowthNotMet_reverts() public {
        _publishFirstToTestLog(
            univocity, keccak256("peak1"), authorityLeaf0, grantTestLog
        );
        assertEq(univocity.logState(TEST_LOG_ID).size, 1);

        // 1 -> 3 growth is +2; require minGrowth 3 so that growth
        // still falls short (2 is not a valid MMR size and must not appear
        // as a proof's treeSize2).
        ConsistencyReceipt memory consistency1to3 = _buildConsistencyReceipt1To3(
            keccak256("peak1"), keccak256("leaf2")
        );
        bytes32[] memory path = _path1(authorityLeaf0);
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID, GRANT_DATA, GC_DATA_LOG, 10, 3, AUTHORITY_LOG_ID, ""
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.MinGrowthNotMet.selector,
                uint64(1),
                uint64(3),
                uint64(3)
            )
        );
        univocity.publishCheckpoint(
            consistency1to3,
            _buildPaymentInclusionProof(1, path),
            IDTIMESTAMP_TEST,
            g
        );
    }

    /// @notice Rule 4 / grant exhaustion: Once log size reaches maxHeight,
    ///    grant is exhausted; next publish reverts.
    function test_rule4_grantExhausted_whenSizeReachesMaxHeight() public {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        PublishGrant memory g0 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, g0);
        ConsistencyReceipt memory consistency0 =
            _buildConsistencyReceipt(_toAcc(leaf0));
        fresh.publishCheckpoint(
            consistency0, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g0
        );
        // maxHeight 3 (not 2): growth jumps 1 -> 3, so the first
        // extend must land exactly on the boundary for the second extend
        // (3 -> 4) to be the one that exceeds it.
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID,
            GRANT_DATA,
            GC_DATA_LOG,
            3,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf1 = _leafCommitment(1, IDTIMESTAMP_TEST, g);
        ConsistencyReceipt memory consistency1to3 =
            _buildConsistencyReceipt1To3(leaf0, leaf1);
        PublishGrant memory g1 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        fresh.publishCheckpoint(
            consistency1to3, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g1
        );

        bytes32 peak1 = keccak256("peak1");
        bytes32 leaf2 = keccak256("leaf2");
        bytes32 leaf3 = keccak256("leaf3");
        bytes32[] memory path = _path1(leaf0);
        ConsistencyReceipt memory receipt1 =
            _buildConsistencyReceipt(_toAcc(peak1));
        fresh.publishCheckpoint(
            receipt1, _buildPaymentInclusionProof(1, path), IDTIMESTAMP_TEST, g
        );
        assertEq(fresh.logState(TEST_LOG_ID).size, 1);

        ConsistencyReceipt memory consistency1to3Data =
            _buildConsistencyReceipt1To3(peak1, leaf2);
        fresh.publishCheckpoint(
            consistency1to3Data,
            _buildPaymentInclusionProof(1, path),
            IDTIMESTAMP_TEST,
            g
        );
        assertEq(fresh.logState(TEST_LOG_ID).size, 3);

        ConsistencyReceipt memory consistency3to4 =
            _buildConsistencyReceipt3To4(peak1, leaf2, leaf3);
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.MaxHeightExceeded.selector,
                uint64(4),
                uint64(3)
            )
        );
        fresh.publishCheckpoint(
            consistency3to4,
            _buildPaymentInclusionProof(1, path),
            IDTIMESTAMP_TEST,
            g
        );
        assertEq(fresh.logState(TEST_LOG_ID).size, 3);
    }
}
