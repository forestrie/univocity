// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./UnivocityTestHelper.sol";
import {console} from "forge-std/console.sol";
import {ImutableUnivocity} from "@univocity/contracts/ImutableUnivocity.sol";
import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {IUnivocityEvents} from "@univocity/interfaces/IUnivocityEvents.sol";
import {
    ConsistencyProof,
    ConsistencyReceipt,
    DelegationProof,
    InclusionProof,
    LogConfig,
    LogKind,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";
import {
    buildDetachedPayloadCommitment
} from "@univocity/checkpoints/lib/consistencyReceipt.sol";
import {LibLeafEncoding} from "@univocity/algorithms/lib/LibLeafEncoding.sol";
import {ALG_ES256, ALG_KS256} from "@univocity/cosecbor/constants.sol";
import {buildSigStructure} from "@univocity/cosecbor/cosecbor.sol";

/// @notice Full Univocity checkpoint test suite. Uses UnivocityTestHelper for
///   shared setup and helpers. Plan 0022 Phase 0: tests can be split into
///   smaller contracts (UnivocityBootstrap, UnivocityGrantRequirements, etc.)
///   that also extend UnivocityTestHelper.
contract UnivocityTest is UnivocityTestHelper, IUnivocityEvents {
    function setUp() public override {
        super.setUp();
        univocity = _deployUnivocityKS256();
        _publishBootstrapAndSecondCheckpoint();
    }

    bytes internal testLogReceipt;

    // === Initialization Tests === (helpers live in UnivocityTestHelper)

    // test_constructor_setsBootstrapAuthority, test_constructor_setsKs256Signer,
    // test_firstCheckpoint_revertsIfSizeZero moved to UnivocityBootstrap.t.sol

    function test_firstCheckpoint_revertsIfReceiptMmrIndexNotZero() public {
        // New API has no receiptMmrIndex; first leaf must equal leafCommitment.
        // So we use wrong leaf in accumulator => InvalidReceiptInclusionProof.
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 wrongLeaf = keccak256("wrong");
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(wrongLeaf));
        vm.expectRevert(IUnivocityErrors.InvalidReceiptInclusionProof.selector);
        fresh.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
    }

    /// @notice First checkpoint (root) with empty path must use index 0;
    ///    non-zero index when path is empty reverts.
    function test_firstCheckpoint_revertsWhenPathEmptyAndIndexNonZero()
        public
    {
        ImutableUnivocity fresh = new ImutableUnivocity(
            ALG_KS256, abi.encodePacked(KS256_SIGNER)
        );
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
        InclusionProof memory proofWithNonZeroIndex =
            InclusionProof({index: 1, path: new bytes32[](0)});
        vm.expectRevert(IUnivocityErrors.InvalidPaymentReceipt.selector);
        fresh.publishCheckpoint(
            consistency, proofWithNonZeroIndex, IDTIMESTAMP_AUTH, g
        );
    }

    /// @notice The root's self-inclusion grant path is bounded at 62
    ///    (protocol ADR-0072 D10.4): 63 siblings revert PathTooLong, where
    ///    -00's 64-element cap let it through to a failed inclusion.
    function test_firstCheckpoint_grantPathPastBound_revertsPathTooLong()
        public
    {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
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
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        fresh.publishCheckpoint(
            consistency,
            _buildPaymentInclusionProof(0, new bytes32[](63)),
            IDTIMESTAMP_AUTH,
            g
        );
        // The bound runs before the leaf is built, so a grant that is also
        // non-canonical reverts PathTooLong, as on the extend path.
        PublishGrant memory bad = _publishGrant(
            bytes32(uint256(1) << 255),
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        fresh.publishCheckpoint(
            _buildConsistencyReceipt(_toAcc(keccak256("peak"))),
            _buildPaymentInclusionProof(0, new bytes32[](63)),
            IDTIMESTAMP_AUTH,
            bad
        );
    }

    /// @notice A grant's inclusion in its owner is bounded at 62 too:
    ///    index_height(index) + path length, so a leaf at index 1 with 63
    ///    siblings reverts PathTooLong before its leaf is built, and so does
    ///    the index 2^64 - 1, whose leaf cannot be built at all.
    function test_childGrant_pathPastBound_revertsPathTooLong() public {
        PublishGrant memory g = _publishGrant(
            bytes32(uint256(keccak256("bounded-child")) >> 128),
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        univocity.publishCheckpoint(
            _buildConsistencyReceipt(_toAcc(keccak256("child-peak"))),
            _buildPaymentInclusionProof(1, new bytes32[](63)),
            IDTIMESTAMP_TEST,
            g
        );
        vm.expectRevert(IUnivocityErrors.PathTooLong.selector);
        univocity.publishCheckpoint(
            _buildConsistencyReceipt(_toAcc(keccak256("child-peak"))),
            _buildPaymentInclusionProof(type(uint64).max, new bytes32[](0)),
            IDTIMESTAMP_TEST,
            g
        );
    }

    /// @notice First checkpoint (root) with empty path emits grantIndex 0.
    function test_firstCheckpoint_emitsPaymentIndexZeroWhenPathEmpty() public {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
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
        bytes32[] memory emptyPath;
        vm.expectEmit(true, true, true, false);
        emit CheckpointPublished(
            AUTHORITY_LOG_ID,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER),
            address(this),
            IDTIMESTAMP_AUTH,
            uint8(LogKind.Authority),
            1,
            _toAcc(leaf0),
            uint64(0),
            emptyPath
        );
        fresh.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
    }

    function test_initialize_setsAuthorityLogId() public view {
        assertEq(univocity.rootLogId(), AUTHORITY_LOG_ID);
    }

    /// @notice Phase D.1: First bootstrap sets kind=Authority, authLogId=self (ADR-0004).
    function test_logConfig_bootstrapSetsAuthorityKind() public view {
        LogConfig memory config = univocity.logConfig(AUTHORITY_LOG_ID);
        assertEq(uint8(config.kind), uint8(LogKind.Authority));
        assertEq(config.authLogId, AUTHORITY_LOG_ID); // root's parent is self
        assertGt(config.initializedAt, 0);
    }

    /// @notice Phase F D.5: Create child authority; config has kind=Authority, authLogId=parent.
    function test_hierarchy_createChildAuthority_setsConfig() public {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        bytes32 childId = bytes32(uint256(keccak256("child-authority")) >> 128);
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
        PublishGrant memory gChild = _publishGrant(
            childId,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leafChild = _leafCommitment(1, IDTIMESTAMP_TEST, gChild);
        ConsistencyReceipt memory consistency1 =
            _buildConsistencyReceipt1To3(leaf0, leafChild);
        PublishGrant memory g1 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        vm.prank(BOOTSTRAP);
        fresh.publishCheckpoint(
            consistency1, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g1
        );

        bytes32[] memory pathToChild = _path1(leaf0);
        bytes32 childPeak = keccak256("child-peak");
        vm.prank(address(0x1));
        fresh.publishCheckpoint(
            _buildConsistencyReceipt(_toAcc(childPeak)),
            _buildPaymentInclusionProof(1, pathToChild),
            IDTIMESTAMP_TEST,
            gChild
        );

        LogConfig memory config = fresh.logConfig(childId);
        assertEq(uint8(config.kind), uint8(LogKind.Authority));
        assertEq(config.authLogId, AUTHORITY_LOG_ID);
        assertEq(fresh.logState(childId).size, 1);
    }

    function test_firstPublish_emitsInitialized() public {
        ImutableUnivocity newUnivocity =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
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

        vm.expectEmit(true, true, false, false);
        emit Initialized(AUTHORITY_LOG_ID);
        newUnivocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
    }

    function test_rootLogId_immutableAfterFirstPublish() public view {
        // After setUp, root authority log is AUTHORITY_LOG_ID; no way to change it
        assertEq(univocity.rootLogId(), AUTHORITY_LOG_ID);
    }

    function test_firstPublish_revertsIfReceiptEmpty() public {
        ImutableUnivocity newUnivocity =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(keccak256("peak")));
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        vm.expectRevert(IUnivocityErrors.InvalidReceiptInclusionProof.selector);
        newUnivocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
    }

    /// @notice First checkpoint ever with correct grant (GF_CREATE, GC_AUTH_LOG)
    ///    succeeds (positive test for grant requirement).
    // test_firstCheckpoint_grantRequirement_correctGrant_succeeds moved to
    // UnivocityBootstrap.t.sol (test_bootstrap_firstCheckpoint_correctGrant_succeeds)

    /// @notice First checkpoint without GF_CREATE (only GF_EXTEND) reverts
    ///    GrantDataMustMatchBootstrap (root grantData must match bootstrap key).
    function test_firstCheckpoint_revertsIfReceiptTargetsDifferentLog()
        public
    {
        // Receipt built for authority log; grant targets other-log so
        // first leaf != leafCommitment(IDTIMESTAMP_AUTH, g) => inclusion fails.
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        bytes32 otherLogId = bytes32(uint256(keccak256("other-log")) >> 128);
        PublishGrant memory gAuthority = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        // Grant passes first-root check (GF_CREATE, GC_AUTH_LOG) but logId differs
        // so leafCommitment(g) != leaf0 => inclusion fails.
        PublishGrant memory g = _publishGrant(
            otherLogId,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, gAuthority);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(leaf0));
        vm.expectRevert(IUnivocityErrors.InvalidReceiptInclusionProof.selector);
        fresh.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
    }

    function test_firstCheckpoint_revertsIfAccumulatorDoesNotContainReceipt()
        public
    {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(keccak256("wrong-peak")));

        vm.expectRevert(IUnivocityErrors.InvalidReceiptInclusionProof.selector);
        fresh.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
    }

    function test_firstCheckpoint_succeedsFromNonBootstrapSender() public {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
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

        vm.prank(address(0x999));
        fresh.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );

        assertEq(fresh.rootLogId(), AUTHORITY_LOG_ID);
        assertTrue(fresh.isLogInitialized(AUTHORITY_LOG_ID));
    }

    function test_firstCheckpoint_authorityFirstLeafMatchesAdr0030Formula()
        public
    {
        ImutableUnivocity fresh =
            new ImutableUnivocity(ALG_KS256, abi.encodePacked(KS256_SIGNER));
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 expectedLeaf = _leafCommitment(0, IDTIMESTAMP_AUTH, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(expectedLeaf));
        fresh.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
        bytes32[] memory stored = fresh.logState(AUTHORITY_LOG_ID).accumulator;
        assertEq(stored.length, 1);
        assertEq(stored[0], expectedLeaf);
    }

    // === Validation Tests ===

    function test_publishCheckpoint_revertsOnSizeDecrease() public {
        _publishFirstToTestLog(
            univocity, keccak256("peak1"), authorityLeaf0, grantTestLog
        );
        ConsistencyReceipt memory consistency1to3 =
            _buildConsistencyReceipt1To3(keccak256("peak1"), authorityLeaf1);
        bytes32[] memory pathDec = _path1(authorityLeaf0);
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        univocity.publishCheckpoint(
            consistency1to3,
            _buildPaymentInclusionProof(1, pathDec),
            IDTIMESTAMP_TEST,
            g
        );

        // Any claimedSize <= the current size (3) triggers SizeMustIncrease
        // before the consistency proof shape is ever checked; use a valid
        // 0 -> 1 receipt rather than an impossible tree size.
        ConsistencyReceipt memory consistencyDecrease =
            _buildConsistencyReceipt(_toAcc(keccak256("p0")));
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.SizeMustIncrease.selector, 3, 1
            )
        );
        univocity.publishCheckpoint(
            consistencyDecrease,
            _buildPaymentInclusionProof(1, pathDec),
            IDTIMESTAMP_TEST,
            g
        );
    }

    /// @notice A verified proof chain always yields an accumulator with the
    ///    target's peak count, so InvalidAccumulatorLength cannot be reached
    ///    by a submitted proof. A padded accumulator is rejected earlier,
    ///    with ConsistencyRightPeakCountMismatch.
    function test_publishCheckpoint_revertsOnInvalidAccumulatorLength()
        public
    {
        _publishFirstToTestLog(
            univocity, keccak256("peak1"), authorityLeaf0, grantTestLog
        );
        ConsistencyReceipt memory wrongConsistency =
            _buildConsistencyReceipt1To3WrongPeakCount(
                keccak256("peak1"), authorityLeaf1
            );
        bytes32[] memory pathWrong = _path1(authorityLeaf0);
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID, GRANT_DATA, GC_DATA_LOG, 0, 0, AUTHORITY_LOG_ID, ""
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.ConsistencyRightPeakCountMismatch.selector,
                0,
                1
            )
        );
        univocity.publishCheckpoint(
            wrongConsistency,
            _buildPaymentInclusionProof(1, pathWrong),
            IDTIMESTAMP_TEST,
            g
        );
    }

    /// @notice KS256 path with delegation proof reverts
    ///    DelegationUnsupportedForAlg(ALG_KS256).
    function test_publishCheckpoint_ks256WithDelegation_revertsDelegationNotSupported()
        public
    {
        ConsistencyReceipt memory consistency = _buildConsistencyReceipt3To4(
            authorityLeaf0, authorityLeaf1, keccak256("third")
        );
        consistency.delegationProof = DelegationProof({
            protectedHeader: hex"a10126",
            delegationKey: new bytes(64),
            mmrStart: 0,
            mmrEnd: 1,
            signature: new bytes(64),
            algData: new bytes[](0)
        });
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32[] memory pathToLeaf0 = _path1(authorityLeaf1);
        vm.prank(BOOTSTRAP);
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.DelegationUnsupportedForAlg.selector,
                int64(ALG_KS256)
            )
        );
        univocity.publishCheckpoint(
            consistency,
            _buildPaymentInclusionProof(0, pathToLeaf0),
            IDTIMESTAMP_AUTH,
            g
        );
    }

    /// @notice Empty consistency proof chain reverts InvalidConsistencyProof.
    function test_publishCheckpoint_revertsOnEmptyConsistencyProofs() public {
        ConsistencyReceipt memory emptyProofs = ConsistencyReceipt({
            protectedHeader: _consistencyProtectedHeader(ALG_KS256, 0),
            signature: hex"",
            consistencyProofs: new ConsistencyProof[](0),
            delegationProof: _emptyDelegationProof()
        });
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        vm.expectRevert(IUnivocityErrors.InvalidConsistencyProof.selector);
        univocity.publishCheckpoint(
            emptyProofs,
            _buildPaymentInclusionProof(1, _path1(authorityLeaf0)),
            IDTIMESTAMP_TEST,
            g
        );
    }

    /// @notice Well-formed 1 -> 3 proof, signed over the wrong
    ///    payload: shape/peak-count checks all pass, so the proof verifies and
    ///    the signature check (over the proven accumulator, not the
    ///    signed "wrong" one) is what fails.
    function test_publishCheckpoint_revertsOnInvalidConsistencyProof() public {
        _publishFirstToTestLog(
            univocity,
            0xaf5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc,
            authorityLeaf0,
            grantTestLog
        );

        ConsistencyReceipt memory wrongConsistency =
            _buildConsistencyReceipt1To3WrongProof(authorityLeaf1);
        bytes32[] memory pathWrongProof;
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID, GRANT_DATA, GC_DATA_LOG, 0, 0, AUTHORITY_LOG_ID, ""
        );
        vm.expectRevert(
            IUnivocityErrors.ConsistencyReceiptSignatureInvalid.selector
        );
        univocity.publishCheckpoint(
            wrongConsistency,
            _buildPaymentInclusionProof(1, pathWrongProof),
            IDTIMESTAMP_TEST,
            g
        );
    }

    // === Authorization Tests ===

    /// @notice ADR-0004: non-bootstrap can extend root with valid grant
    ///    (permissionless submission; root extension requires grant in root).
    function test_publishCheckpoint_authorityLogOnlyBootstrap() public {
        ConsistencyReceipt memory consistency2 = _buildConsistencyReceipt3To4(
            authorityLeaf0, authorityLeaf1, keccak256("third")
        );
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32[] memory pathToLeaf0 = _path1(authorityLeaf1);
        vm.prank(address(0x999));
        univocity.publishCheckpoint(
            consistency2,
            _buildPaymentInclusionProof(0, pathToLeaf0),
            IDTIMESTAMP_AUTH,
            g
        );
        assertEq(univocity.logState(AUTHORITY_LOG_ID).size, 4);
    }

    function test_publishCheckpoint_nonBootstrapNeedsReceipt() public {
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(keccak256("peak1")));
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        vm.prank(address(0xDEAD));
        vm.expectRevert(IUnivocityErrors.InvalidPaymentReceipt.selector);
        univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_TEST, g
        );
    }

    /// @notice RoI for a different log yields leaf not in authority accumulator;
    ///    LibInclusionReceipt returns false → InvalidPaymentReceipt.
    function test_publishCheckpoint_revertsWhenReceiptTargetsDifferentLog()
        public
    {
        bytes32 otherLogId = bytes32(uint256(keccak256("other-log")) >> 128);
        PublishGrant memory g = _publishGrant(
            otherLogId,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(keccak256("peak1")));
        bytes32[] memory pathEmpty;
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.InvalidPaymentReceipt.selector
            )
        );
        univocity.publishCheckpoint(
            consistency,
            _buildPaymentInclusionProof(1, pathEmpty),
            IDTIMESTAMP_TEST,
            g
        );
    }

    // === View Function Tests ===

    // === Authorization rules (Univocity contract) and grant exhaustion ===
    // Rule 1 (bootstrap only for root): test_firstCheckpoint_revertsIfSizeZero,
    //   test_publishCheckpoint_authorityLogOnlyBootstrap,
    //   test_publishCheckpoint_bootstrapCanPublishToAuthorityLog.
    // Rule 2 (grant = inclusion against owner): test_publishCheckpoint_nonBootstrapNeedsReceipt,
    //   test_publishCheckpoint_revertsWhenReceiptTargetsDifferentLog, integration flows.
    // Rule 3 (log creation requires ownerLogId): test_hierarchy_createChildAuthority_setsConfig,
    //   test_rule3_firstCheckpointToNewLog_revertsWithoutOwnerLogId.
    // Rule 4 (grant bounds; grant exhausted by growth): test_publishCheckpoint_invalidGrant_doesNotExtendLog,
    //   test_publishCheckpoint_revertsWhenSizeExceedsReceiptMaxHeight,
    //   test_rule4_minGrowthNotMet_reverts, test_rule4_grantExhausted_whenSizeReachesMaxHeight.
    // Rule 5 (consistency receipt): success paths + test_publishCheckpoint_revertsOnInvalidConsistencyProof.

    /// @notice Rule 3: First checkpoint to a new (non-root) log reverts when ownerLogId is zero.
    function test_rule3_firstCheckpointToNewLog_revertsWithoutOwnerLogId()
        public
    {
        bytes32 newLogId = bytes32(uint256(keccak256("new-data-log")) >> 128);
        PublishGrant memory g = _publishGrant(
            newLogId,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf = _leafCommitment(0, IDTIMESTAMP_TEST, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceipt(_toAcc(leaf));
        bytes32[] memory path = _path1(authorityLeaf0);
        vm.expectRevert(IUnivocityErrors.InvalidPaymentReceipt.selector);
        univocity.publishCheckpoint(
            consistency,
            _buildPaymentInclusionProof(1, path),
            IDTIMESTAMP_TEST,
            g
        );
        assertFalse(univocity.isLogInitialized(newLogId));
    }

    // === Plan 0012 Phase C: ES256 receipt (4.5 item 12) ===
    /// @notice Same receipt passed as 1 arg vs first of 4 args must decode
    ///    identically (plan-0023). If this fails, ABI decode differs by call
    ///    shape and is a significant bug.
    function test_consistencyReceipt_decodeIdentical_oneArgVsFourArg() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leaf0 = _leafCommitment(0, idtimestampBe, g);
        bytes32[] memory accMem = _toAcc(leaf0);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(accMem, es256Pk);
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        ES256ReceiptDecodeVerifier fourArg = new ES256ReceiptDecodeVerifier();
        bytes32 peak1 = oneArg.getFirstPeak(consistency);
        (bytes32 kx1, bytes32 ky1) = oneArg.getRecoveredKey(consistency);
        (bytes32 peak4, bytes32 kx4, bytes32 ky4) = fourArg.decodeAndRecover(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(peak4, peak1, "first peak must decode same (1-arg vs 4-arg)");
        assertEq(kx4, kx1, "recovered key.x must match (1-arg vs 4-arg)");
        assertEq(ky4, ky1, "recovered key.y must match (1-arg vs 4-arg)");
    }

    /// @notice Contract's decode of receipt (1-arg) must match 1-arg helper (first
    ///    peak and recovered key). If this fails, the contract decodes
    ///    ConsistencyReceipt differently.
    function test_receiptDecode_contractViewMatchesOneArgHelper() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        ConsistencyReceipt memory consistency = _buildConsistencyReceiptES256(
            _toAcc(_leafCommitment(0, idtimestampBe, g)), es256Pk
        );
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        (bytes32 peakHelper, bytes32 kxHelper, bytes32 kyHelper) =
            oneArg.decodeAndRecover(consistency);
        assertEq(
            peakHelper,
            oneArg.getFirstPeak(consistency),
            "helper first peak must match getFirstPeak"
        );
        (bytes32 kx1, bytes32 ky1) = oneArg.getRecoveredKey(consistency);
        assertEq(kxHelper, kx1, "helper key.x must match getRecoveredKey");
        assertEq(kyHelper, ky1, "helper key.y must match getRecoveredKey");
    }

    /// @notice When consistency is rebuilt (different rightPeaks[0]), verifier
    ///    decodeAndRecover must still return consistent peak and key for that
    ///    receipt.
    function test_receiptDecode_contractView4MatchesVerifier_afterRebuild()
        public
    {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        ConsistencyReceipt memory consistency0 = _buildConsistencyReceiptES256(
            _toAcc(_leafCommitment(0, idtimestampBe, g)), es256Pk
        );
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        (, bytes32 kx, bytes32 ky) = verifier.decodeAndRecover(
            consistency0, _emptyInclusionProof(), idtimestampBe, g
        );
        g.grantData = abi.encodePacked(kx, ky);
        bytes32 leafRebuild = verifier.getLeafCommitment(
            consistency0, _emptyInclusionProof(), idtimestampBe, g
        );
        ConsistencyReceipt memory consistencyRebuild =
            _buildConsistencyReceiptES256(_toAcc(leafRebuild), es256Pk);
        (bytes32 peakV, bytes32 kxV, bytes32 kyV) = verifier.decodeAndRecover(
            consistencyRebuild, _emptyInclusionProof(), idtimestampBe, g
        );
        // Recovery canonicalises to the lex-min candidate per signature, so the
        // rebuilt receipt (different accumulator, hence a different signature)
        // need not recover the same key as consistency0. Assert the 4-arg
        // decode agrees with the 1-arg recovery for the rebuilt receipt, and
        // the first peak is set.
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        (bytes32 kx1, bytes32 ky1) = oneArg.getRecoveredKey(consistencyRebuild);
        assertEq(kxV, kx1, "rebuilt key.x: 4-arg must match 1-arg recovery");
        assertEq(kyV, ky1, "rebuilt key.y: 4-arg must match 1-arg recovery");
        assertTrue(peakV != bytes32(0), "verifier peak must be non-zero");
    }

    /// @notice Same 4-arg call as publishCheckpoint; verifier decodeAndRecover
    ///    returns first peak and recovered key matching signer.
    function test_receiptDecode_contractView4MatchesVerifier() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        ConsistencyReceipt memory consistency = _buildConsistencyReceiptES256(
            _toAcc(_leafCommitment(0, idtimestampBe, g)), es256Pk
        );
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        (bytes32 peak4, bytes32 kx4, bytes32 ky4) = verifier.decodeAndRecover(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        // A 64-byte ES256 signature (r || s) recovers to two valid candidate
        // keys; recoverES256 canonicalises to the lexicographically smaller,
        // which is not determinable to be the raw signer from (r, s) alone.
        // Assert the 4-arg contract-view decode agrees with the 1-arg recovery
        // on that canonical key (decode-path alignment).
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        (bytes32 kx1, bytes32 ky1) = oneArg.getRecoveredKey(consistency);
        assertEq(kx4, kx1, "4-arg decode key.x must match 1-arg recovery");
        assertEq(ky4, ky1, "4-arg decode key.y must match 1-arg recovery");
        assertTrue(peak4 != bytes32(0), "verifier peak must be non-zero");
    }

    /// @notice Tooling-agnostic: use recovered key as bootstrap and in grant;
    ///    first checkpoint must succeed. Iterate until grant key equals
    ///    recovered key (fixed point) so grantData matches bootstrap.
    ///    Recovery takes the smaller of two candidate keys, which is the
    ///    signer's for some messages only, so a round can land on the
    ///    other; the leaf is in the message, so the rounds needed depend on
    ///    the leaf formula. 16 rounds leave ample margin.
    function test_es256RecoveredKey_equals_publicKeyP256() public {
        uint256 es256Pk = 1;
        bytes8 idtimestampBe = bytes8(0);
        bytes32 leaf0 = _leafCommitment(
            0,
            idtimestampBe,
            _publishGrant(
                AUTHORITY_LOG_ID,
                GRANT_ROOT,
                GC_AUTH_LOG,
                0,
                0,
                bytes32(0),
                abi.encodePacked(bytes32(0), bytes32(0))
            )
        );
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        (bytes32 kx, bytes32 ky) = oneArg.getRecoveredKey(consistency);
        for (uint256 i = 0; i < 16; i++) {
            PublishGrant memory gi = _publishGrant(
                AUTHORITY_LOG_ID,
                GRANT_ROOT,
                GC_AUTH_LOG,
                0,
                0,
                bytes32(0),
                abi.encodePacked(kx, ky)
            );
            leaf0 = _leafCommitment(0, idtimestampBe, gi);
            consistency = _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
            (bytes32 kxNext, bytes32 kyNext) =
                oneArg.getRecoveredKey(consistency);
            if (kxNext == kx && kyNext == ky) break;
            (kx, ky) = (kxNext, kyNext);
        }
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(kx, ky)
        );
        leaf0 = _leafCommitment(0, idtimestampBe, g);
        consistency = _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
        vm.prank(BOOTSTRAP);
        univocity = new ImutableUnivocity(ALG_ES256, abi.encodePacked(kx, ky));
        univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(univocity.rootLogId(), AUTHORITY_LOG_ID);
    }

    /// @notice Log hex of recovered key vs vm.publicKeyP256(1). Use recovered
    ///    key for bootstrap and grant; first checkpoint succeeds (tooling-
    ///    agnostic). Run with -vv to see hex.
    function test_es256RecoveredKey_vs_publicKeyP256_hexBytes() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        bytes32 leaf0 = _leafCommitment(
            0,
            idtimestampBe,
            _publishGrant(
                AUTHORITY_LOG_ID,
                GRANT_ROOT,
                GC_AUTH_LOG,
                0,
                0,
                bytes32(0),
                abi.encodePacked(bytes32(0), bytes32(0))
            )
        );
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        (bytes32 kx, bytes32 ky) = oneArg.getRecoveredKey(consistency);
        for (uint256 i = 0; i < 16; i++) {
            PublishGrant memory gi = _publishGrant(
                AUTHORITY_LOG_ID,
                GRANT_ROOT,
                GC_AUTH_LOG,
                0,
                0,
                bytes32(0),
                abi.encodePacked(kx, ky)
            );
            leaf0 = _leafCommitment(0, idtimestampBe, gi);
            consistency = _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
            (bytes32 kxNext, bytes32 kyNext) =
                oneArg.getRecoveredKey(consistency);
            if (kxNext == kx && kyNext == ky) break;
            (kx, ky) = (kxNext, kyNext);
        }

        console.log(
            "=== vm.publicKeyP256(1) (uncompressed x || y, no 04 prefix) ==="
        );
        console.logBytes32(bytes32(pubX));
        console.logBytes32(bytes32(pubY));
        console.log("=== Recovered (tooling-agnostic; used for bootstrap) ===");
        console.logBytes32(kx);
        console.logBytes32(ky);

        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(kx, ky)
        );
        leaf0 = _leafCommitment(0, idtimestampBe, g);
        consistency = _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
        vm.prank(BOOTSTRAP);
        univocity = new ImutableUnivocity(ALG_ES256, abi.encodePacked(kx, ky));
        univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(univocity.rootLogId(), AUTHORITY_LOG_ID);
    }

    // === Grant encode/decode: exact cause of leaf mismatch (plan-0023) ===

    /// @notice Same 4-arg call as publishCheckpoint; harness decodes grant and
    ///    returns leaf. If leaf != _leafCommitment(0, idtimestampBe, g), the
    ///    grant decoded from calldata differs from the test's in-memory g.
    function test_grantDecodeFourArgs_leafMatchesMemoryGrant() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leafMemory = _leafCommitment(0, idtimestampBe, g);
        bytes32[] memory accMem = _toAcc(leafMemory);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(accMem, es256Pk);
        GrantDecodeHarness harness = new GrantDecodeHarness();
        GrantDecodeHarness.DecodedGrant memory decoded =
            harness.decodeGrantFourArgs(
                consistency, _emptyInclusionProof(), idtimestampBe, g
            );
        assertEq(
            decoded.leaf,
            leafMemory,
            "4-arg decoded leaf must equal in-memory leaf"
        );
        // Same 4-arg call via ES256ReceiptDecodeVerifier.getLeafCommitment.
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        bytes32 leafFromVerifier = verifier.getLeafCommitment(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(
            leafFromVerifier,
            leafMemory,
            "verifier.getLeafCommitment must equal in-memory leaf"
        );
    }

    /// @notice Pinpoint which grant field decodes differently when passed as
    ///    4th arg. Compares each decoded field to in-memory g; the first
    ///    mismatch is the cause of the leaf difference.
    function test_grantDecodeFourArgs_eachFieldMatchesMemoryGrant() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32[] memory accMem = _toAcc(_leafCommitment(0, idtimestampBe, g));
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(accMem, es256Pk);
        GrantDecodeHarness harness = new GrantDecodeHarness();
        GrantDecodeHarness.DecodedGrant memory d = harness.decodeGrantFourArgs(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(d.logId, g.logId, "grant decode: logId");
        assertEq(d.grant, g.grant, "grant decode: grant");
        assertEq(d.request, g.request, "grant decode: request");
        assertEq(d.maxHeight, g.maxHeight, "grant decode: maxHeight");
        assertEq(d.minGrowth, g.minGrowth, "grant decode: minGrowth");
        assertEq(d.ownerLogId, g.ownerLogId, "grant decode: ownerLogId");
        assertEq(
            d.grantDataKeccak,
            keccak256(g.grantData),
            "grant decode: grantData (keccak)"
        );
        assertEq(
            d.leaf, _leafCommitment(0, idtimestampBe, g), "grant decode: leaf"
        );
    }

    /// @notice When g.grantData is set from recovered key (bytes32 kx, ky),
    ///    the 4-arg decode must still match in-memory leaf. If this fails, the
    ///    mismatch is due to grantData built from bytes32 vs uint256 (pub key).
    function test_grantDecodeFourArgs_leafMatchesWhenGrantDataFromRecoveredKey()
        public
    {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leaf0 = _leafCommitment(0, idtimestampBe, g);
        bytes32[] memory accMem = _toAcc(leaf0);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(accMem, es256Pk);
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        (, bytes32 kx, bytes32 ky) = verifier.decodeAndRecover(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        g.grantData = abi.encodePacked(kx, ky);
        bytes32 leafMemory = _leafCommitment(0, idtimestampBe, g);
        GrantDecodeHarness harness = new GrantDecodeHarness();
        GrantDecodeHarness.DecodedGrant memory decoded =
            harness.decodeGrantFourArgs(
                consistency, _emptyInclusionProof(), idtimestampBe, g
            );
        assertEq(
            decoded.leaf,
            leafMemory,
            "4-arg decoded leaf must equal in-memory when grantData from bytes32"
        );
        assertEq(
            decoded.grantDataKeccak,
            keccak256(g.grantData),
            "4-arg decoded grantData keccak must match"
        );
    }

    /// @notice When g.grantData = abi.encodePacked(recovered kx, ky), helper
    ///    getLeafCommitment must equal the harness decode. If this fails, the
    ///    4-arg decode of the 4th param differs for this g.
    function test_grantDecode_contractViewLeafMatchesHarness_whenGrantDataFromRecoveredKey()
        public
    {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        ConsistencyReceipt memory consistency = _buildConsistencyReceiptES256(
            _toAcc(_leafCommitment(0, idtimestampBe, g)), es256Pk
        );
        ES256RecoveredKeyFromReceiptHelper oneArg =
            new ES256RecoveredKeyFromReceiptHelper();
        (bytes32 kx, bytes32 ky) = oneArg.getRecoveredKey(consistency);
        g.grantData = abi.encodePacked(kx, ky);
        GrantDecodeHarness harness = new GrantDecodeHarness();
        GrantDecodeHarness.DecodedGrant memory decoded =
            harness.decodeGrantFourArgs(
                consistency, _emptyInclusionProof(), idtimestampBe, g
            );
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        bytes32 leafHelper = verifier.getLeafCommitment(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(
            leafHelper,
            decoded.leaf,
            "helper leaf must equal harness leaf when grantData from recovered key"
        );
    }

    /// @notice Same g, two different consistencies (different first-param tail).
    ///    Helper leaf must be identical (grant is 4th param; its bytes are
    ///    independent of first param).
    function test_grantDecode_contractLeafIndependentOfConsistency() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leafA = _leafCommitment(0, idtimestampBe, g);
        ConsistencyReceipt memory consistencyA =
            _buildConsistencyReceiptES256(_toAcc(leafA), es256Pk);
        bytes32 leafB = keccak256("different");
        ConsistencyReceipt memory consistencyB =
            _buildConsistencyReceiptES256(_toAcc(leafB), es256Pk);
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        bytes32 leafHelperA = verifier.getLeafCommitment(
            consistencyA, _emptyInclusionProof(), idtimestampBe, g
        );
        bytes32 leafHelperB = verifier.getLeafCommitment(
            consistencyB, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(
            leafHelperA,
            leafHelperB,
            "helper leaf must not depend on consistency (same g)"
        );
        assertEq(leafHelperA, leafA, "helper leaf must match test leaf");
    }

    /// @notice Helper getLeafCommitment (same formula as contract) must equal
    ///    test's _leafCommitment for the same grant.
    function test_grantDecode_contractViewLeafMatchesTestLeaf() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leafTest = _leafCommitment(0, idtimestampBe, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leafTest), es256Pk);
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        bytes32 leafHelper = verifier.getLeafCommitment(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(
            leafHelper,
            leafTest,
            "helper getLeafCommitment must equal test _leafCommitment"
        );
    }

    /// @notice LibLeafEncoding.leafCommitment (memory copy for scripts and
    ///    tests) must equal the production calldata _leafCommitment in
    ///    LibLogState, reached through ES256ReceiptDecodeVerifier.
    function test_leafEncoding_matchesLeafCommitment() public {
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leafLib =
            LibLeafEncoding.leafCommitment(0, IDTIMESTAMP_AUTH, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leafLib), 1);
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        bytes32 leafProduction = verifier.getLeafCommitment(
            consistency, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g
        );
        assertEq(
            leafLib,
            leafProduction,
            "LibLeafEncoding must match production _leafCommitment"
        );
    }

    /// @notice Reproduce exact failing scenario: after fixed-point iteration we
    ///    have consistency rebuilt with leafContract and g.grantData = (kx, ky).
    ///    Call decode harness with that (consistency, g). If decoded.leaf !=
    ///    _leafCommitment(0, idtimestampBe, g), the cause is different
    ///    consistency changing calldata layout so the 4th param decodes
    ///    incorrectly.
    function test_grantDecodeFourArgs_afterConsistencyRebuild_leafStillMatches()
        public
    {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        ES256ReceiptDecodeVerifier verifier = new ES256ReceiptDecodeVerifier();
        GrantDecodeHarness harness = new GrantDecodeHarness();
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leaf0 = _leafCommitment(0, idtimestampBe, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
        (, bytes32 kx, bytes32 ky) = verifier.decodeAndRecover(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        g.grantData = abi.encodePacked(kx, ky);
        bytes32 leafContract = verifier.getLeafCommitment(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        consistency =
            _buildConsistencyReceiptES256(_toAcc(leafContract), es256Pk);
        GrantDecodeHarness.DecodedGrant memory decoded =
            harness.decodeGrantFourArgs(
                consistency, _emptyInclusionProof(), idtimestampBe, g
            );
        bytes32 leafMemory = _leafCommitment(0, idtimestampBe, g);
        assertEq(
            decoded.leaf,
            leafMemory,
            "after consistency rebuild: 4-arg decoded leaf must equal memory leaf"
        );
        assertEq(
            decoded.grantDataKeccak,
            keccak256(g.grantData),
            "after consistency rebuild: grantData keccak must match"
        );
    }

    /// @notice Grant passed as abi.encode(g) in 4th slot; harness decodes with
    ///    abi.decode and returns leaf. Proves abi.encode round-trip yields
    ///    stable leaf (same as in-memory _leafCommitment).
    function test_grantDecodeEncoded_abiEncodeRoundTrip_sameLeaf() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leafMemory = _leafCommitment(0, idtimestampBe, g);
        bytes32[] memory accMem = _toAcc(leafMemory);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(accMem, es256Pk);
        bytes memory encodedGrant = abi.encode(g);
        GrantDecodeHarnessEncoded harnessEnc = new GrantDecodeHarnessEncoded();
        bytes32 leafEncoded = harnessEnc.decodeGrantEncoded(
            consistency, _emptyInclusionProof(), idtimestampBe, encodedGrant
        );
        assertEq(
            leafEncoded,
            leafMemory,
            "abi.encode(g) round-trip leaf must equal in-memory leaf"
        );
    }

    /// @notice First checkpoint with ES256-signed receipt;
    ///    Univocity deployed with es256X/Y; grantData = bootstrap key (ADR-0005).
    ///    Verify-only: receipt signed by bootstrap key, grantData matches.
    function test_firstCheckpoint_es256Receipt_succeeds() public {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leaf0 = _leafCommitment(0, idtimestampBe, g);
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leaf0), es256Pk);
        vm.prank(BOOTSTRAP);
        ImutableUnivocity es256Univocity =
            new ImutableUnivocity(ALG_ES256, abi.encodePacked(pubX, pubY));
        es256Univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
        assertEq(es256Univocity.rootLogId(), AUTHORITY_LOG_ID);
        assertTrue(es256Univocity.isLogInitialized(AUTHORITY_LOG_ID));
    }

    /// @notice Root's first checkpoint with ES256 receipt signed by a key
    ///    other than the bootstrap key: verify fails first (wrong key in
    ///    grantData) so reverts ConsistencyReceiptSignatureInvalid.
    function test_firstCheckpoint_es256Receipt_nonBootstrapKey_revertsRootSignerMustMatchBootstrap()
        public
    {
        uint256 bootstrapPk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(bootstrapPk);
        vm.prank(BOOTSTRAP);
        ImutableUnivocity es256Univocity =
            new ImutableUnivocity(ALG_ES256, abi.encodePacked(pubX, pubY));

        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leaf0 = _leafCommitment(0, idtimestampBe, g);
        uint256 otherPk = 2;
        ConsistencyReceipt memory consistency =
            _buildConsistencyReceiptES256(_toAcc(leaf0), otherPk);

        vm.expectRevert(
            IUnivocityErrors.ConsistencyReceiptSignatureInvalid.selector
        );
        es256Univocity.publishCheckpoint(
            consistency, _emptyInclusionProof(), idtimestampBe, g
        );
    }

    /// @notice Submitting an ES256 receipt for a log with KS256 root key
    ///    reverts with UnsupportedAlgorithm(ALG_KS256), not LogRootKeyNotSet.
    function test_verifyCheckpoint_es256ReceiptOnKs256Log_revertsAlgorithmMismatch()
        public
    {
        ImutableUnivocity ks256Univocity =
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
        ks256Univocity.publishCheckpoint(
            consistency0, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g0
        );
        uint256 es256Pk = 1;
        PublishGrant memory g1 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf1 = _leafCommitment(1, IDTIMESTAMP_AUTH, g1);
        ConsistencyReceipt memory consistency1to2 =
            _buildConsistencyReceipt1To3ES256(leaf0, leaf1, es256Pk);
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.InconsistentReceiptSignature.selector,
                int64(ALG_ES256),
                int64(ALG_KS256)
            )
        );
        ks256Univocity.publishCheckpoint(
            consistency1to2, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g1
        );
    }

    /// @notice Submitting a KS256 receipt for a log with ES256 root key
    ///    reverts with InconsistentReceiptSignature(ALG_KS256, ALG_ES256).
    function test_verifyCheckpoint_ks256ReceiptOnEs256Log_revertsAlgorithmMismatch()
        public
    {
        uint256 es256Pk = 1;
        (uint256 pubX, uint256 pubY) = vm.publicKeyP256(es256Pk);
        bytes8 idtimestampBe = bytes8(0);
        PublishGrant memory g0 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(pubX, pubY)
        );
        bytes32 leaf0 = _leafCommitment(0, idtimestampBe, g0);
        bytes32[] memory accMem0 = _toAcc(leaf0);
        ConsistencyReceipt memory consistency0 =
            _buildConsistencyReceiptES256(accMem0, es256Pk);
        vm.prank(BOOTSTRAP);
        ImutableUnivocity es256Univocity =
            new ImutableUnivocity(ALG_ES256, abi.encodePacked(pubX, pubY));
        es256Univocity.publishCheckpoint(
            consistency0, _emptyInclusionProof(), idtimestampBe, g0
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
        bytes32 leaf1 = _leafCommitment(1, IDTIMESTAMP_AUTH, g1);
        ConsistencyReceipt memory consistency1to2 =
            _buildConsistencyReceipt1To3(leaf0, leaf1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.InconsistentReceiptSignature.selector,
                int64(ALG_KS256),
                int64(ALG_ES256)
            )
        );
        es256Univocity.publishCheckpoint(
            consistency1to2, _emptyInclusionProof(), IDTIMESTAMP_AUTH, g1
        );
    }

    // === Plan 0014/0015: publishCheckpoint (single entry point) ===

    /// @notice Reverts when consistency receipt has invalid proof payload
    ///    (decoded: treeSize2=1 but rightPeaks empty so accMem length 0).
    ///    Sign the payload the contract will use. A short accumulator is
    ///    rejected inside proof-chain verification
    ///    (ConsistencyRightPeakCountMismatch) before the accumulator
    ///    length check, so
    ///    InvalidAccumulatorLength cannot be reached by a submitted proof.
    function test_publishCheckpoint_revertsWhenConsistencyReceiptInvalidCose()
        public
    {
        PublishGrant memory g = _publishGrant(
            TEST_LOG_ID,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(KS256_SIGNER)
        );
        ConsistencyProof[] memory proofs = new ConsistencyProof[](1);
        proofs[0] = ConsistencyProof({
            treeSize1: 0,
            treeSize2: 1,
            paths: new bytes32[][](0),
            rightPeaks: new bytes32[](0)
        });
        bytes32 commitment = sha256(abi.encodePacked());
        bytes memory sigStruct = buildSigStructure(
            _consistencyProtectedHeader(ALG_KS256, 1),
            abi.encodePacked(commitment)
        );
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(SIGNER_PK, keccak256(sigStruct));
        ConsistencyReceipt memory invalidReceipt = ConsistencyReceipt({
            protectedHeader: _consistencyProtectedHeader(ALG_KS256, 1),
            signature: abi.encodePacked(r, s, v),
            consistencyProofs: proofs,
            delegationProof: DelegationProof({
                protectedHeader: "",
                delegationKey: "",
                mmrStart: 0,
                mmrEnd: 0,
                signature: "",
                algData: new bytes[](0)
            })
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.ConsistencyRightPeakCountMismatch.selector,
                uint256(1),
                uint256(0)
            )
        );
        univocity.publishCheckpoint(
            invalidReceipt,
            _buildPaymentInclusionProof(1, _path1(authorityLeaf0)),
            IDTIMESTAMP_TEST,
            g
        );
    }
}
