// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Bootstrap and first-checkpoint tests for Univocity. Plan 0022 Phase 0:
///   split from Univocity.t.sol; uses UnivocityTestHelper. Add first-checkpoint
///   bootstrap tests here (Plan 0022 Phase 4).

import "./UnivocityTestHelper.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";
import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {
    ConsistencyReceipt,
    PublishGrant
} from "@univocity/interfaces/types.sol";

contract UnivocityBootstrapTest is UnivocityTestHelper {
    function setUp() public override {
        super.setUp();
        univocity = _deployUnivocityKS256();
    }

    function test_bootstrap_constructor_setsKs256Signer() public view {
        assertEq(univocity.ks256Signer(), KS256_SIGNER);
    }

    function test_bootstrap_firstCheckpoint_revertsIfSizeZero() public {
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        vm.prank(BOOTSTRAP);
        try univocity.publishCheckpoint(
            _buildConsistencyReceiptSizeZero(),
            _emptyInclusionProof(),
            IDTIMESTAMP_AUTH,
            g
        ) {
            fail("expected revert");
        } catch (bytes memory) {
            // any revert is acceptable (e.g. InvalidConsistencyProof)
        }
    }

    function test_bootstrap_firstCheckpoint_correctGrant_succeeds() public {
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(leaf0));
        univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
        assertEq(univocity.rootLogId(), AUTHORITY_LOG_ID);
    }

    // === Root log id bound to the instance address ===

    /// @notice A root grant whose logId is not the one derived from the
    ///    instance's own address is refused, though the bootstrap key
    ///    signed it, and the root stays unset.
    function testFuzz_bootstrap_firstCheckpoint_rootLogIdNotDerived_reverts(uint128 id)
        public
    {
        bytes32 expected = _rootLogIdOf(address(univocity));
        bytes32 given = bytes32(uint256(id));
        vm.assume(given != expected);
        PublishGrant memory g = _publishGrant(
            given,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        ConsistencyReceipt memory consistency = _buildConsistencyReceipt(
            _toAcc(_leafCommitment(0, IDTIMESTAMP_AUTH, g))
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.RootLogIdNotDerived.selector, expected, given
            )
        );
        univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
        assertEq(univocity.rootLogId(), bytes32(0));
    }
}
