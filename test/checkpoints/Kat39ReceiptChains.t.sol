// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice FOR-568: the receipt_chains section of the cross-language KAT-39
///    fixture (test/fixtures/checkpoint-receipt-kat39.json, version 3). Each
///    row is a relayed checkpoint receipt whose unprotected header carries
///    vdp(396) => {-2 => [+ consistency-proof]} on the wire — the draft's
///    consistency-proofs = [ + consistency-proof ] form, one proof per
///    sealed step in fold order (see the fixture's
///    "conventions"."receipt_chain"). univocity does not decode that CBOR
///    array on-chain: ConsistencyReceipt.consistencyProofs
///    (src/interfaces/types.sol) is already the pre-decoded
///    ConsistencyProof[] a relayer would submit. gen_kat39_vectors.py
///    pre-decodes each row's consistency_proofs_hex entries off-chain (the
///    fixture's own CBOR array [tree_size_1, tree_size_2, paths,
///    right_peaks] per proof) into Kat39Vectors.receiptChains(), and each
///    row is submitted to publishCheckpoint exactly as a relayer would.
///
///    TEST_LOG is bootstrapped to tree-size 1 with the exact KAT-39
///    accumulator at that size (fixture receipts["es256/0-to-1"]), under a
///    root key set to the fixture's fixed ES256 test key
///    (Kat39Vectors.ES256_X/Y). Every receipt_chains row declares
///    trusted_tree_size_1 = 1, so this bootstrap makes TEST_LOG's stored
///    state match the fixture's own fold exactly, and each row's protected
///    header and signature are submitted unchanged.
import "./UnivocityTestHelper.sol";
import {
    ConsistencyProof,
    ConsistencyReceipt,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";
import {Kat39Vectors} from "../fixtures/Kat39Vectors.sol";

contract Kat39ReceiptChainsTest is UnivocityTestHelper {
    PublishGrant internal grantTestLogES256;

    function setUp() public override {
        super.setUp();
        univocity = _deployUnivocityKS256();

        // Authority bootstrap (first checkpoint), same as
        // _publishBootstrapAndSecondCheckpoint. The second checkpoint below
        // differs: it includes TEST_LOG's grant under grantTestLogES256
        // (ES256 grantData) rather than the shared helper's grantTestLog
        // (KS256 grantData), so the inclusion proof TEST_LOG's own
        // checkpoints carry proves the grant actually anchored in the
        // authority tree.
        PublishGrant memory grant0 = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        authorityLeaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, grant0);
        ConsistencyReceipt memory consistency0 =
            _buildConsistencyReceipt(_toAcc(authorityLeaf0));
        univocity.publishCheckpoint(
            consistency0, _emptyInclusionProof(), IDTIMESTAMP_AUTH, grant0
        );

        grantTestLogES256 = _publishGrant(
            TEST_LOG_ID,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            AUTHORITY_LOG_ID,
            abi.encodePacked(Kat39Vectors.ES256_X, Kat39Vectors.ES256_Y)
        );
        bytes32 testLogGrantLeaf =
            _leafCommitment(1, IDTIMESTAMP_TEST, grantTestLogES256);
        ConsistencyReceipt memory consistency1 =
            _buildConsistencyReceipt1To3(authorityLeaf0, testLogGrantLeaf);
        vm.prank(BOOTSTRAP);
        univocity.publishCheckpoint(
            consistency1, _emptyInclusionProof(), IDTIMESTAMP_AUTH, grant0
        );

        // Bootstrap TEST_LOG to tree-size 1 at the exact KAT-39 accumulator,
        // signed by the fixture's fixed ES256 key (receipts["es256/0-to-1"],
        // protected header and signature unchanged).
        Kat39Vectors.ReceiptVector memory r0 = _receipt("es256/0-to-1");
        bytes32 acc1 = bytes32(r0.detachedPayload);
        ConsistencyProof[] memory bootstrapProofs = new ConsistencyProof[](1);
        bootstrapProofs[0] = ConsistencyProof({
            treeSize1: 0,
            treeSize2: 1,
            paths: new bytes32[][](0),
            rightPeaks: _oneHash(acc1)
        });
        ConsistencyReceipt memory bootstrap = ConsistencyReceipt({
            protectedHeader: r0.protectedHeader,
            signature: r0.signature,
            consistencyProofs: bootstrapProofs,
            delegationProof: _emptyDelegationProof()
        });
        univocity.publishCheckpoint(
            bootstrap,
            _buildPaymentInclusionProof(1, _path1(authorityLeaf0)),
            IDTIMESTAMP_TEST,
            grantTestLogES256
        );
        assertEq(univocity.logState(TEST_LOG_ID).size, 1);
        assertEq(univocity.logState(TEST_LOG_ID).accumulator[0], acc1);
    }

    // -----------------------------------------------------------------
    // helpers
    // -----------------------------------------------------------------

    function _oneHash(bytes32 a) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](1);
        out[0] = a;
    }

    function _receipt(string memory name)
        internal
        pure
        returns (Kat39Vectors.ReceiptVector memory)
    {
        Kat39Vectors.ReceiptVector[] memory rows = Kat39Vectors.receipts();
        for (uint256 i = 0; i < rows.length; i++) {
            if (keccak256(bytes(rows[i].name)) == keccak256(bytes(name))) {
                return rows[i];
            }
        }
        revert(string.concat("no receipt row ", name));
    }

    function _chain(string memory name)
        internal
        pure
        returns (Kat39Vectors.ReceiptChainVector memory)
    {
        Kat39Vectors.ReceiptChainVector[] memory rows =
            Kat39Vectors.receiptChains();
        for (uint256 i = 0; i < rows.length; i++) {
            if (keccak256(bytes(rows[i].name)) == keccak256(bytes(name))) {
                return rows[i];
            }
        }
        revert(string.concat("no receipt_chains row ", name));
    }

    /// @notice The receipt a relayer submits for a chain row: its protected
    ///    header and signature unchanged, its proofs pre-decoded.
    function _submission(Kat39Vectors.ReceiptChainVector memory row)
        internal
        pure
        returns (ConsistencyReceipt memory receipt)
    {
        ConsistencyProof[] memory proofs =
            new ConsistencyProof[](row.steps.length);
        for (uint256 i = 0; i < row.steps.length; i++) {
            proofs[i] = ConsistencyProof({
                treeSize1: row.steps[i].treeSize1,
                treeSize2: row.steps[i].treeSize2,
                paths: row.steps[i].paths,
                rightPeaks: row.steps[i].rightPeaks
            });
        }
        receipt = ConsistencyReceipt({
            protectedHeader: row.protectedHeader,
            signature: row.signature,
            consistencyProofs: proofs,
            delegationProof: _emptyDelegationProof()
        });
    }

    function _publishChain(ConsistencyReceipt memory receipt) internal {
        univocity.publishCheckpoint(
            receipt,
            _buildPaymentInclusionProof(1, _path1(authorityLeaf0)),
            IDTIMESTAMP_TEST,
            grantTestLogES256
        );
    }

    // -----------------------------------------------------------------
    // rows
    // -----------------------------------------------------------------

    function test_everyRowIsTrustedFromSizeOne() public pure {
        Kat39Vectors.ReceiptChainVector[] memory rows =
            Kat39Vectors.receiptChains();
        assertEq(rows.length, 3);
        for (uint256 i = 0; i < rows.length; i++) {
            assertEq(rows[i].trustedTreeSize1, 1, rows[i].name);
            assertEq(rows[i].algName, "ES256", rows[i].name);
        }
    }

    /// @notice accept/chain-1-3-4-7: three sealed steps relayed under one
    ///    signature; folding them in order from the tree-size-1 accumulator
    ///    reaches tree-size 7, the last proof's treeSize2 and the header's
    ///    signed size (label -65933, ADR-0066). Accepted; TEST_LOG advances
    ///    to size 7 at the KAT-39 accumulator for that size, the row's
    ///    detached payload.
    function test_acceptChain1347() public {
        Kat39Vectors.ReceiptChainVector memory row =
            _chain("accept/chain-1-3-4-7");
        assertEq(row.result, "accept");

        _publishChain(_submission(row));

        assertEq(univocity.logState(TEST_LOG_ID).size, row.treeSize2);
        assertEq(
            univocity.logState(TEST_LOG_ID).accumulator[0],
            bytes32(row.detachedPayload)
        );
    }

    /// @notice reject/chain-middle-step-off-by-one (chain_not_contiguous):
    ///    the first step ends at size 3, and the second declares size 2 as
    ///    its origin. The paths and the signature are the genuine ones from
    ///    the accepted chain; only the comparison between consecutive
    ///    steps' sizes rejects it (verifyConsistencyProofChain's base check,
    ///    run inside publishCheckpoint before the signature is read).
    function test_rejectChain_middleStepOffByOne() public {
        Kat39Vectors.ReceiptChainVector memory row =
            _chain("reject/chain-middle-step-off-by-one");
        assertEq(row.reason, "chain_not_contiguous");
        assertEq(row.steps[0].treeSize2, 3);
        assertEq(row.steps[1].treeSize1, 2);

        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.ConsistencyBaseMismatch.selector, 3, 2
            )
        );
        _publishChain(_submission(row));
        assertEq(univocity.logState(TEST_LOG_ID).size, 1);
    }

    /// @notice reject/chain-signed-size-is-an-intermediate-step
    ///    (signed_size_mismatch): a genuine receipt for 1 -> 4 with the
    ///    4 -> 7 step appended under its signature, so the protected header
    ///    signs tree-size-2 = 4, an intermediate step, not the last proof's
    ///    treeSize2 (7). The proofs fold to 7 without error; the mismatch is
    ///    only between the signed size and the size the chain actually
    ///    reaches (ConsistencyReceiptSizeMismatch, ADR-0066).
    function test_rejectChain_signedSizeIsIntermediateStep() public {
        Kat39Vectors.ReceiptChainVector memory row =
            _chain("reject/chain-signed-size-is-an-intermediate-step");
        assertEq(row.reason, "signed_size_mismatch");

        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.ConsistencyReceiptSizeMismatch.selector, 7, 4
            )
        );
        _publishChain(_submission(row));
        assertEq(univocity.logState(TEST_LOG_ID).size, 1);
    }
}
