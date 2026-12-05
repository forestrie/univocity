// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {
    GF_AUTH_LOG,
    GF_CREATE,
    GF_EXTEND,
    GC_AUTH_LOG
} from "@univocity/interfaces/constants.sol";
import {buildSigStructure} from "@univocity/cosecbor/cosecbor.sol";
import {
    buildDetachedPayloadCommitment
} from "@univocity/checkpoints/lib/consistencyReceipt.sol";
import {LibLeafEncoding} from "@univocity/algorithms/lib/LibLeafEncoding.sol";
import {
    ConsistencyProof,
    ConsistencyReceipt,
    DelegationProof,
    InclusionProof,
    PublishGrant
} from "@univocity/interfaces/types.sol";

/// @title LibRootBootstrap
/// @notice The root authority log's first checkpoint, as the root-bootstrap
///    scripts build it: the root grant as leaf 0, the consistency proof from
///    size 0 to 1, and the receipt over it, unsigned. The Sig_structure's
///    detached payload is the accumulator, as the contract rebuilds it
///    (buildDetachedPayloadCommitment). The scripts sign it
///    with the bootstrap key (ES256) or have the Safe approve it (KS256,
///    ERC-1271). Auth model:
///    https://github.com/forestrie/univocity/blob/main/docs/arc/arc-0017-auth-overview.md
/// @dev The root log id is an input. The contract refuses a grant whose
///    log id has a non-zero high 16 bytes (GrantLogIdNotCanonical; protocol
///    ADR-0076, amending ADR-0072 D3): a log id is a UUID in the low half,
///    left-padded. The -00 root log id, keccak256("authority-log"), breaks
///    that rule, so every builder here refuses such an id before building.
library LibRootBootstrap {
    /// @notice Environment variable the scripts read the root log id from,
    ///    as 32-byte hex. There is no default.
    string internal constant ROOT_LOG_ID_ENV = "ROOT_LOG_ID";

    /// @notice idtimestamp of the root grant's leaf.
    bytes8 internal constant IDTIMESTAMP = bytes8(0);

    /// @notice The root grant: create, extend and authority log.
    uint256 internal constant GRANT_ROOT = GF_CREATE | GF_EXTEND | GF_AUTH_LOG;

    /// @notice Protected header of an ES256 root's first checkpoint
    ///    receipt: {1: -7, 395: 3, tree-size-2: 1} (ADR-0066), the layout
    ///    the sealer signs. The size is signed; the contract requires it to
    ///    match the proof's treeSize2.
    bytes internal constant ES256_PROTECTED_HEADER =
        hex"a3012619018b033a0001018c01";

    /// @notice As ES256_PROTECTED_HEADER, with alg KS256 (-65799).
    bytes internal constant KS256_PROTECTED_HEADER =
        hex"a3013a0001010619018b033a0001018c01";

    /// @notice The root log id's high 16 bytes are not zero, so the -01
    ///    contract would refuse the payload (GrantLogIdNotCanonical).
    error RootLogIdNotCanonical(bytes32 rootLogId);

    /// @notice Reverts RootLogIdNotCanonical unless rootLogId's high 16
    ///    bytes are zero.
    function requireCanonical(bytes32 rootLogId) internal pure {
        if (uint256(rootLogId) >> 128 != 0) {
            revert RootLogIdNotCanonical(rootLogId);
        }
    }

    /// @notice Builds the root's first checkpoint.
    /// @param rootLogId The root authority log id; its high half must be
    ///    zero.
    /// @param grantData The bootstrap key the instance was deployed with:
    ///    x ‖ y for ES256, the signer address for KS256.
    /// @param protectedHeader ES256_PROTECTED_HEADER or
    ///    KS256_PROTECTED_HEADER.
    /// @return grant The root grant, leaf 0 of the root log.
    /// @return receipt The consistency receipt, with an empty signature.
    /// @return sigStructure The COSE Sig_structure the signer signs:
    ///    sha256 of it for ES256, keccak256 of it for KS256.
    function build(
        bytes32 rootLogId,
        bytes memory grantData,
        bytes memory protectedHeader
    )
        internal
        pure
        returns (
            PublishGrant memory grant,
            ConsistencyReceipt memory receipt,
            bytes memory sigStructure
        )
    {
        requireCanonical(rootLogId);
        grant = PublishGrant({
            logId: rootLogId,
            grant: GRANT_ROOT,
            request: GC_AUTH_LOG,
            maxHeight: 0,
            minGrowth: 0,
            ownerLogId: bytes32(0),
            grantData: grantData
        });

        bytes32[] memory accumulator = new bytes32[](1);
        accumulator[0] = LibLeafEncoding.leafCommitment(0, IDTIMESTAMP, grant);

        ConsistencyProof[] memory proofs = new ConsistencyProof[](1);
        proofs[0] = ConsistencyProof({
            treeSize1: 0,
            treeSize2: 1,
            paths: new bytes32[][](0),
            rightPeaks: accumulator
        });

        // The detached payload is the contract's own: the raw peaks
        // (ADR-0046), not a hash of them.
        sigStructure = buildSigStructure(
            protectedHeader, buildDetachedPayloadCommitment(accumulator)
        );

        receipt = ConsistencyReceipt({
            protectedHeader: protectedHeader,
            signature: "",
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
    }

    /// @notice publishCheckpoint calldata for the root's first checkpoint:
    ///    the grant is self-included at index 0 with an empty path.
    function publishCalldata(
        ConsistencyReceipt memory receipt,
        PublishGrant memory grant
    ) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IUnivocity.publishCheckpoint,
            (receipt, rootInclusion(), IDTIMESTAMP, grant)
        );
    }

    /// @notice The root grant's inclusion proof: leaf 0 of a size-1 log.
    function rootInclusion() internal pure returns (InclusionProof memory) {
        return InclusionProof({index: 0, path: new bytes32[](0)});
    }
}
