// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A grant's logId and ownerLogId are 32-byte values whose high 16
///   bytes are zero; the 16-byte UUID is the low half (protocol ADR-0076,
///   amending ADR-0072 D3). Every verifier refuses otherwise, the contract
///   with GrantLogIdNotCanonical. Without the rule a grant whose logId
///   begins d2 84 can have an inner-hash preimage equal to a statement's
///   data-hash input, so the leaf of a crafted statement in the owner's log
///   would prove a grant the owner never issued.
///
///   The refusal sits in the grant leaf (_leafCommitment), which the root's
///   first checkpoint and every inclusion against an owner log
///   (LibLogState.verifyGrantInclusionStorage) build. The tables below run
///   each row with the grant's leaf genuinely in the owner's log, so only
///   the log-id rule can refuse it.

import "./UnivocityTestHelper.sol";
import {
    ConsistencyReceipt,
    LogState,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";
import {
    LibLogState,
    _leafCommitment
} from "@univocity/algorithms/lib/LibLogState.sol";

/// @notice Calldata entry points to the grant leaf and to grant inclusion
///    against a stored owner log, as publishCheckpoint reaches them.
contract GrantLogIdHarness {
    using LibLogState for LogState;

    LogState internal owner;

    function setOwner(bytes32[] calldata acc, uint64 size) external {
        owner.accumulator = acc;
        owner.size = size;
    }

    function leaf(uint64 mmrIndex, bytes8 ts, PublishGrant calldata g)
        external
        pure
        returns (bytes32)
    {
        return _leafCommitment(mmrIndex, ts, g);
    }

    function verify(
        PublishGrant calldata g,
        bytes8 ts,
        uint64 index,
        bytes32[] calldata path
    ) external view returns (bool) {
        return owner.verifyGrantInclusionStorage(g, ts, index, path);
    }
}

contract UnivocityGrantLogIdTest is UnivocityTestHelper {
    struct Row {
        string name;
        bytes32 id;
        bool refused;
    }

    /// @notice A log id as issuers write it: the UUID in the low 16 bytes.
    bytes32 internal constant UUID_ID =
        bytes32(uint256(0x6f1c7e2a9b3d4c5e8f0a1b2c3d4e5f60));
    /// @notice A UUID whose first byte is ff: the high half is still zero.
    bytes32 internal constant UUID_FF_ID =
        bytes32(uint256(0xff1c7e2a9b3d4c5e8f0a1b2c3d4e5f60));
    /// @notice High byte 01 over the same UUID.
    bytes32 internal constant HIGH_BYTE_01_ID =
        bytes32((uint256(0x01) << 248) | uint256(UUID_ID));
    /// @notice Begins d2 84, as a COSE_Sign1 (tag 18, array of 4) does: the
    ///    preimage a statement's data-hash takes.
    bytes32 internal constant D284_ID =
        bytes32((uint256(0xd284) << 240) | uint256(UUID_ID));
    /// @notice The high half's last byte, byte 15, is 01.
    bytes32 internal constant BYTE_15_ID =
        bytes32((uint256(0x01) << 128) | uint256(UUID_ID));

    bytes8 internal constant TS = bytes8(uint64(0x0000019a2b3c4d5e));

    GrantLogIdHarness internal h;

    function setUp() public override {
        super.setUp();
        h = new GrantLogIdHarness();
    }

    function _rows() internal pure returns (Row[] memory rows) {
        rows = new Row[](6);
        rows[0] = Row("high byte 01", HIGH_BYTE_01_ID, true);
        rows[1] = Row("begins d2 84", D284_ID, true);
        rows[2] = Row("byte 15 is 01", BYTE_15_ID, true);
        rows[3] = Row("uuid, high half zero", UUID_ID, false);
        rows[4] = Row("uuid begins ff", UUID_FF_ID, false);
        rows[5] = Row("all zero", bytes32(0), false);
    }

    function _grant(bytes32 logId, bytes32 ownerLogId)
        internal
        view
        returns (PublishGrant memory)
    {
        return _publishGrant(
            logId,
            GRANT_DATA,
            GC_DATA_LOG,
            0,
            0,
            ownerLogId,
            abi.encodePacked(KS256_SIGNER)
        );
    }

    function _expectRefused(bytes32 id) internal {
        vm.expectRevert(
            abi.encodeWithSelector(
                IUnivocityErrors.GrantLogIdNotCanonical.selector, id
            )
        );
    }

    /// @notice Grant inclusion against an owner log whose only leaf is the
    ///    grant's own: refused on the log-id rule alone, else proved.
    function _checkInclusionRow(Row memory row, PublishGrant memory g)
        internal
    {
        bytes32[] memory acc = new bytes32[](1);
        acc[0] = LibLeafEncoding.leafCommitment(0, TS, g);
        h.setOwner(acc, 1);
        bytes32[] memory path = new bytes32[](0);
        if (row.refused) {
            _expectRefused(row.id);
            h.verify(g, TS, 0, path);
        } else {
            assertTrue(h.verify(g, TS, 0, path), row.name);
        }
    }

    // === The grant leaf, per field ===

    function test_grantInclusion_logIdTable() public {
        Row[] memory rows = _rows();
        for (uint256 i = 0; i < rows.length; i++) {
            _checkInclusionRow(rows[i], _grant(rows[i].id, UUID_ID));
        }
    }

    function test_grantInclusion_ownerLogIdTable() public {
        Row[] memory rows = _rows();
        for (uint256 i = 0; i < rows.length; i++) {
            _checkInclusionRow(rows[i], _grant(UUID_ID, rows[i].id));
        }
    }

    function testFuzz_grantLeaf_logIdHighHalfNotZero_reverts(
        uint128 high,
        uint128 uuid
    ) public {
        vm.assume(high != 0);
        bytes32 id = bytes32((uint256(high) << 128) | uuid);
        PublishGrant memory g = _grant(id, UUID_ID);
        _expectRefused(id);
        h.leaf(0, TS, g);
    }

    function testFuzz_grantLeaf_ownerLogIdHighHalfNotZero_reverts(
        uint128 high,
        uint128 uuid
    ) public {
        vm.assume(high != 0);
        bytes32 id = bytes32((uint256(high) << 128) | uuid);
        PublishGrant memory g = _grant(UUID_ID, id);
        _expectRefused(id);
        h.leaf(0, TS, g);
    }

    /// @notice A zero high half leaves the leaf as the packed encoding gives
    ///    it (LibLeafEncoding), for any UUIDs and node index.
    function testFuzz_grantLeaf_zeroHighHalf_matchesEncoding(
        uint128 logUuid,
        uint128 ownerUuid,
        uint64 index
    ) public view {
        index = uint64(bound(index, 0, type(uint64).max - 1));
        PublishGrant memory g =
            _grant(bytes32(uint256(logUuid)), bytes32(uint256(ownerUuid)));
        assertEq(
            h.leaf(index, TS, g), LibLeafEncoding.leafCommitment(index, TS, g)
        );
    }

    // === publishCheckpoint ===

    /// @notice The root's first checkpoint proves its grant by
    ///    self-inclusion at index 0; a non-canonical logId or ownerLogId
    ///    is refused there too.
    function test_rootFirstCheckpoint_logIdTables() public {
        Row[] memory rows = _rows();
        for (uint256 i = 0; i < rows.length; i++) {
            if (rows[i].id == bytes32(0)) continue; // the root needs a logId
            _checkRootRow(rows[i], rows[i].id, bytes32(0));
            _checkRootRow(rows[i], UUID_ID, rows[i].id);
        }
    }

    function _checkRootRow(Row memory row, bytes32 logId, bytes32 ownerLogId)
        internal
    {
        // The instance's root log id is the grant's; a non-canonical one,
        // which no address carries, is refused before that is checked.
        univocity = _imutableAt(
            row.refused ? AUTHORITY_LOG_ID : logId,
            ALG_KS256,
            abi.encodePacked(KS256_SIGNER)
        );
        PublishGrant memory root = _publishGrant(
            logId,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            ownerLogId,
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, root);
        ConsistencyReceipt memory receipt =
            _buildConsistencyReceipt(_toAcc(leaf0));
        if (row.refused) _expectRefused(row.id);
        univocity.publishCheckpoint(
            receipt, _emptyInclusionProof(), IDTIMESTAMP_AUTH, root
        );
        if (!row.refused) assertEq(univocity.rootLogId(), logId, row.name);
    }

    /// @notice The forged-grant shape: the owner's log holds, at index 1, the
    ///    leaf of a grant with a non-canonical logId (as a crafted statement
    ///    whose data-hash input is that grant's preimage would put it there).
    ///    The child's first checkpoint proves that leaf with a valid path and
    ///    is still refused.
    function test_childFirstCheckpoint_includedGrant_logIdTable() public {
        Row[] memory rows = _rows();
        for (uint256 i = 0; i < rows.length; i++) {
            if (rows[i].id == bytes32(0)) continue; // a log needs a logId
            _checkChildRow(rows[i]);
        }
    }

    function _checkChildRow(Row memory row) internal {
        univocity = _deployUnivocityKS256();
        PublishGrant memory root = _publishGrant(
            AUTHORITY_LOG_ID,
            GRANT_ROOT,
            GC_AUTH_LOG,
            0,
            0,
            bytes32(0),
            abi.encodePacked(KS256_SIGNER)
        );
        bytes32 leaf0 = _leafCommitment(0, IDTIMESTAMP_AUTH, root);
        univocity.publishCheckpoint(
            _buildConsistencyReceipt(_toAcc(leaf0)),
            _emptyInclusionProof(),
            IDTIMESTAMP_AUTH,
            root
        );
        PublishGrant memory child = _grant(row.id, AUTHORITY_LOG_ID);
        bytes32 leaf1 = _leafCommitment(1, IDTIMESTAMP_TEST, child);
        univocity.publishCheckpoint(
            _buildConsistencyReceipt1To3(leaf0, leaf1),
            _emptyInclusionProof(),
            IDTIMESTAMP_AUTH,
            root
        );
        if (row.refused) _expectRefused(row.id);
        _publishFirstToTestLog(
            univocity, keccak256("child-peak"), leaf0, child
        );
        if (!row.refused) {
            assertTrue(univocity.isLogInitialized(row.id), row.name);
        }
    }
}
