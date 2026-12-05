// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IUnivocity} from "@univocity/interfaces/IUnivocity.sol";
import {
    GF_ALG_MASK,
    GF_AUTH_LOG,
    GF_CREATE,
    GF_EXTEND,
    GF_GC_MASK,
    GF_DATA_LOG,
    GF_REQUIRES_USER_VERIFICATION,
    GC_AUTH_LOG,
    GC_DATA_LOG,
    P256_P
} from "@univocity/interfaces/constants.sol";
import {
    LogKind,
    LogConfig,
    LogState,
    ConsistencyProof,
    ConsistencyReceipt,
    InclusionProof,
    DelegationProof,
    PublishGrant
} from "@univocity/interfaces/types.sol";
import {IUnivocityErrors} from "@univocity/interfaces/IUnivocityErrors.sol";
import {
    ALG_ES256,
    ALG_ES256_WEBAUTHN,
    ALG_KS256,
    LABEL_TREE_SIZE_2
} from "@univocity/cosecbor/constants.sol";
import {
    extractAlgorithm,
    extractAlgorithmAndUintLabel,
    verifyES256DetachedPayload,
    verifyKS256DetachedPayload,
    UnsupportedAlgorithm
} from "@univocity/cosecbor/cosecbor.sol";
import {
    decodeDelegationKeyES256,
    verifyDelegationProofKS256,
    verifyDelegationProofP256
} from "@univocity/checkpoints/lib/delegationVerifier.sol";
import {
    verifyConsistencyProofChain,
    buildDetachedPayloadCommitment
} from "@univocity/checkpoints/lib/consistencyReceipt.sol";
import {MAX_HEIGHT} from "@univocity/algorithms/constants.sol";
import {
    verifyInclusion,
    boundedHeightAndLastLeaf
} from "@univocity/algorithms/includedRoot.sol";
import {
    LibLogState,
    _leafCommitment
} from "@univocity/algorithms/lib/LibLogState.sol";
import {peaksBitmap} from "@univocity/algorithms/peaks.sol";
import {popcount64} from "@univocity/algorithms/binUtils.sol";

/// @title _Univocity
/// @notice Abstract base for Univocity-style transparency contracts (plan 0027).
///    Implementers supply the bootstrap key via internal getters so that
///    bootstrap can be fixed at construction (immutable) or via an
///    initializer (storage slot for upgradeability).
/// @dev All bootstrap access goes through _bootstrapAlg(), _bootstrapKS256Signer(),
///    _bootstrapES256X(), _bootstrapES256Y(). Concrete contracts implement these.
///    Implementers may fix bootstrap at construction (immutable) or via an
///    initializer (storage). Using storage for bootstrap (e.g. upgradeable path)
///    costs more gas per publishCheckpoint than immutables. Upgradable
///    implementations must set bootstrap before the root log is established and
///    should use a one-shot or carefully guarded initializer.
abstract contract _Univocity is IUnivocity, IUnivocityErrors {
    using LibLogState for LogState;

    // === Bootstrap accessors (implemented by concrete contract) ===

    /// @notice COSE algorithm for the bootstrap key (ALG_KS256 or ALG_ES256).
    function _bootstrapAlg() internal view virtual returns (int64);

    /// @notice Bootstrap key as KS256 signer address; address(0) when alg is ES256.
    function _bootstrapKS256Signer() internal view virtual returns (address);

    /// @notice Bootstrap key as ES256 P-256 x-coordinate; zero when alg is KS256.
    function _bootstrapES256X() internal view virtual returns (bytes32);

    /// @notice Bootstrap key as ES256 P-256 y-coordinate; zero when alg is KS256.
    function _bootstrapES256Y() internal view virtual returns (bytes32);

    // === State (no bootstrap storage on base) ===

    /// @notice The log ID of the root authority log. Set on the first
    ///    successful publishCheckpoint (signed by bootstrap key); zero until then.
    ///    Always the id derived from this instance's address: its first 16
    ///    bytes, left-padded to 32.
    bytes32 public rootLogId;

    mapping(bytes32 => LogState) private _logs;
    mapping(bytes32 => LogConfig) private _logConfigs;

    /// @notice Bootstrap key bytes (same encoding as bootstrapConfig return).
    ///    Used for grantData comparison so the base does not call external.
    function _getBootstrapKeyBytes() internal view returns (bytes memory) {
        if (_bootstrapKS256Signer() != address(0)) {
            return abi.encodePacked(_bootstrapKS256Signer());
        }
        return abi.encodePacked(_bootstrapES256X(), _bootstrapES256Y());
    }

    /// @notice Bootstrap key in opaque form (same as constructor). Plan 0018.
    /// @return bootstrapAlg COSE alg (ALG_KS256 or ALG_ES256).
    /// @return bootstrapKey 20 bytes (KS256) or 64 bytes (ES256).
    function bootstrapConfig()
        external
        view
        returns (int64 bootstrapAlg, bytes memory bootstrapKey)
    {
        bootstrapAlg = _bootstrapAlg();
        bootstrapKey = _getBootstrapKeyBytes();
    }

    // === View Functions ===

    /// @notice Returns the mutable state of a log (accumulator, size).
    function logState(bytes32 logId) external view returns (LogState memory) {
        return _logs[logId];
    }

    /// @inheritdoc IUnivocity
    function committingPeak(bytes32 logId, uint256 index)
        external
        view
        returns (uint64 size, bytes32 peak)
    {
        (size, peak) = _logs[logId].committingPeakStorage(index);
    }

    /// @notice Returns the immutable config of a log (kind, authLogId, rootKey, initializedAt).
    function logConfig(bytes32 logId)
        external
        view
        returns (LogConfig memory)
    {
        return _logConfigs[logId];
    }

    /// @notice Returns the per-log root public key for delegation (ADR-0032).
    ///    ES256 only: 64-byte rootKey decoded to (x, y).
    function logRootKey(bytes32 logId)
        external
        view
        returns (bytes32 rootKeyX, bytes32 rootKeyY)
    {
        return _decodeLogRootKeyES256(logId);
    }

    /// @notice Returns whether a log has received at least one checkpoint.
    /// @param logId The 32-byte log identifier.
    /// @return True if the log has been initialized (first checkpoint
    ///    published), false otherwise.
    function isLogInitialized(bytes32 logId) external view returns (bool) {
        return _logConfigs[logId].initializedAt != 0;
    }

    // === Checkpoint Publishing ===

    /// @notice Publish a checkpoint from a pre-decoded consistency receipt
    ///    and optional inclusion proof (grant).
    /// @dev Authorization: target = publishGrant.logId. Root not yet set:
    ///   first checkpoint ever; grant = self-inclusion (index 0, path
    ///   within the 62 bound); logId must be derived from address(this)
    ///   (RootLogIdNotDerived); signer key (from grantData) must match
    ///   bootstrap key; grantData must equal bootstrap key bytes (rule 1).
    ///   First checkpoint to a new log: ownerLogId required; inclusion
    ///   verified against owner; kind from grant (rule 2, 3).
    ///   Extend existing log: inclusion verified against config.authLogId
    ///   (rule 2). Grant bounds minGrowth, maxHeight checked (rule 4).
    function publishCheckpoint(
        ConsistencyReceipt calldata consistencyParts,
        InclusionProof calldata grantInclusionProof,
        bytes8 grantIDTimestampBe,
        PublishGrant calldata publishGrant
    ) external {
        bytes32 logId = publishGrant.logId;
        LogState storage log = _logs[logId];
        LogConfig storage config = _logConfigs[logId];

        if (consistencyParts.consistencyProofs.length == 0) {
            revert InvalidConsistencyProof();
        }
        _validateConsistencyProofBounds(consistencyParts.consistencyProofs);
        // Use final proof's treeSize2 for pre-checks so we can reject bad grants
        // before running the consistency proof chain.
        uint64 claimedSize =
            consistencyParts.consistencyProofs[
                consistencyParts.consistencyProofs.length - 1
            ].treeSize2;

        // New log must have at least one leaf; reject claimed size 0.
        if (config.initializedAt == 0 && claimedSize == 0) {
            revert InvalidConsistencyProof();
        }
        _validateCheckpointSizeIncrease(logId, claimedSize);
        // Rule 4: grant bounds — size must be within maxHeight and meet minGrowth.
        _checkPublishGrantBoundsMaxHeight(claimedSize, publishGrant);
        uint64 currentSize = log.size;
        if (claimedSize < currentSize + publishGrant.minGrowth) {
            revert MinGrowthNotMet(
                currentSize, claimedSize, publishGrant.minGrowth
            );
        }
        bytes32[] memory initialAcc = _accumulatorToMemory(log);
        bytes32[] memory accMem = verifyConsistencyProofChain(
            initialAcc, currentSize, consistencyParts.consistencyProofs
        );
        _validateCheckpointAccumulatorLength(claimedSize, accMem);

        bytes memory detachedPayload = buildDetachedPayloadCommitment(accMem);

        // If the verification fails the function reverts. rootKeyToSet will
        // have length zero for all checkpoints on a log except the first.
        bytes memory rootKeyToSet = _verifyCheckpointSignature(
            logId,
            claimedSize,
            consistencyParts,
            detachedPayload,
            config,
            consistencyParts.delegationProof,
            publishGrant.grant,
            publishGrant.grantData
        );

        // --- Apply grant: verify inclusion, register new logs (rules 1, 2, 3) ---
        bytes32 authForInclusion = _applyInclusionGrant(
            logId,
            claimedSize,
            grantInclusionProof,
            grantIDTimestampBe,
            publishGrant,
            accMem,
            rootKeyToSet
        );

        _updateLogState(
            logId,
            authForInclusion,
            claimedSize,
            accMem,
            grantIDTimestampBe,
            grantInclusionProof.index,
            grantInclusionProof.path
        );
    }

    /// @notice Apply grant: verify inclusion, set config and emit LogRegistered
    ///    for new logs (rules 1, 2, 3). Reverts on failure.
    /// @return authLogId Log against which inclusion was verified (logId when
    ///    creating the root; rootLogId for root extension; owner for others).
    function _applyInclusionGrant(
        bytes32 logId,
        uint64 claimedSize,
        InclusionProof calldata grantInclusionProof,
        bytes8 grantIDTimestampBe,
        PublishGrant calldata publishGrant,
        bytes32[] memory accMem,
        bytes memory rootKeyToSet
    ) internal returns (bytes32 authLogId) {
        LogConfig storage config = _logConfigs[logId];

        if (rootLogId == bytes32(0)) {
            // Rule 1: First checkpoint ever = root authority log. Grant must
            // have GF_CREATE and GF_AUTH_LOG; request must be GC_AUTH_LOG.
            uint256 g = publishGrant.grant;
            uint256 req = publishGrant.request & GF_GC_MASK;
            if (
                (g & GF_CREATE) == 0 || (g & GF_AUTH_LOG) == 0
                    || req != GC_AUTH_LOG
            ) {
                revert GrantRequirement(GF_CREATE | GF_AUTH_LOG, GC_AUTH_LOG);
            }

            // Grant is inclusion proof against the first leaf (index 0) in the
            // new tree.
            if (claimedSize < 1) revert FirstCheckpointSizeTooSmall();

            // Root's first checkpoint: grant is self-inclusion at index 0
            // (claimedSize >= 1). The path is bounded at 62 (PathTooLong,
            // protocol ADR-0072 D10.4) before the leaf is built.
            if (grantInclusionProof.index != 0) {
                revert InvalidPaymentReceipt();
            }
            boundedHeightAndLastLeaf(0, grantInclusionProof.path.length);

            if (!verifyInclusion(
                    0,
                    _leafCommitment(0, grantIDTimestampBe, publishGrant),
                    grantInclusionProof.path,
                    accMem,
                    claimedSize
                )) {
                revert InvalidReceiptInclusionProof();
            }

            // The root log id is this instance's own: the first 16 bytes of
            // its address, left-padded to 32. The receipt names no
            // instance, so without this a root approved for one instance
            // would set the root of any other sharing its bootstrap key.
            // address(this) is the proxy when called through one.
            bytes32 expected = bytes32(uint256(uint160(address(this)) >> 32));
            if (logId != expected) {
                revert RootLogIdNotDerived(expected, logId);
            }

            config.initializedAt = block.number;
            config.kind = LogKind.Authority;
            config.authLogId = logId;
            // rootKey is opaque: 64 bytes (ES256) or 20 bytes (KS256 address).
            if (rootKeyToSet.length == 64 || rootKeyToSet.length == 20) {
                config.rootKey = rootKeyToSet;
            }
            emit LogRegistered(logId, logId, config.rootKey);

            rootLogId = logId;
            emit Initialized(logId);

            return logId;
        }
        // Root extension (after creation) and extend existing data/child log:
        // grant = inclusion proof against this log's authLogId (root = self).
        // First checkpoint to a non-root log (root already exists; this branch
        // cannot be reached for the root authority log). Resolve the log
        // against which we apply the grant (owner), then same proof checks as
        // for extending an existing log.

        if (config.initializedAt == 0) {
            if (publishGrant.ownerLogId == bytes32(0)) {
                revert InvalidPaymentReceipt();
            }

            authLogId = publishGrant.ownerLogId;

            uint256 g = publishGrant.grant;
            uint256 req = publishGrant.request & GF_GC_MASK;
            if ((g & GF_CREATE) == 0) {
                revert GrantRequirement(
                    GF_CREATE | GF_AUTH_LOG | GF_DATA_LOG, 0
                );
            }
            if (req == GC_AUTH_LOG) {
                if ((g & GF_AUTH_LOG) == 0) {
                    revert GrantRequirement(
                        GF_CREATE | GF_AUTH_LOG | GF_DATA_LOG, GC_AUTH_LOG
                    );
                }

                config.kind = LogKind.Authority;
            } else if (req == GC_DATA_LOG) {
                if ((g & GF_DATA_LOG) == 0) {
                    revert GrantRequirement(
                        GF_CREATE | GF_AUTH_LOG | GF_DATA_LOG, GC_DATA_LOG
                    );
                }

                config.kind = LogKind.Data;
            } else {
                revert GrantRequirement(
                    GF_CREATE | GF_AUTH_LOG | GF_DATA_LOG, 0
                );
            }

            if (logId == rootLogId) {
                if (logId != authLogId) revert BootstrapLogMustUseSelf();
                if (req != GC_AUTH_LOG) revert BootstrapLogMustBeAuthLog();
            }

            config.initializedAt = block.number;
            config.authLogId = authLogId;
            // Same opaque rootKey encoding as root authority log (20 | 64).
            if (rootKeyToSet.length == 64 || rootKeyToSet.length == 20) {
                config.rootKey = rootKeyToSet;
            }

            emit LogRegistered(logId, authLogId, config.rootKey);
        } else {
            authLogId = config.authLogId;

            if ((publishGrant.grant & GF_EXTEND) == 0) {
                revert GrantRequirement(GF_EXTEND, 0);
            }
        }

        LogState storage ownerLog = _logs[authLogId];
        // verifyGrantInclusionStorage bounds the path at 62 (PathTooLong,
        // protocol ADR-0072 D10.4) before it builds the leaf.
        // An empty path is a PROOF, not a missing proof. It asserts the grant
        // leaf IS one of the owner's accumulator peaks, so there is no sibling
        // to hash against. This is the normal shape whenever the grant leaf is
        // the owner's last leaf and the owner's leaf count is odd (the leaf is
        // then a height-0 perfect subtree, i.e. a peak). Creating a child log
        // hits it about half the time, because the create grant is by
        // construction the owner's most recent leaf: for an owner with N
        // leaves the grant is leaf N-1, a lone peak exactly when N is odd.
        //
        // Accepting an empty path is ALWAYS safe: verifyGrantInclusionStorage
        // below still decides, and for an empty path it degrades to an exact
        // peak match rather than a weaker check —
        //   - proofLengthRootStorage(acc, size, 0) selects the height-0 peak
        //     via peakIndex(leafCount, 0); when the owner has no lone-leaf
        //     peak (even leaf count) that index is out of range and it returns
        //     bytes32(0) -> false;
        //   - includedRoot(i, leaf, []) returns the leaf unchanged.
        // So the test reduces to `grant leaf == owner's height-0 peak`, and it
        // fails closed. An omitted or forged proof cannot pass: the leaf is
        // sha256 over the grant's own fields (rule 2 — see _leafCommitment),
        // so a caller cannot choose it to collide with a real peak, and
        // verifyInclusionStorage rejects size == 0 outright.
        //
        // Requiring `ownerLog.size == 1` here (the previous guard) rejected
        // every legitimate lone-peak grant against a grown owner log, and the
        // publisher terminally acks a mined revert — permanently stranding the
        // child log. Soundness lives in the peak match, not in this guard.
        if (!ownerLog.verifyGrantInclusionStorage(
                publishGrant,
                grantIDTimestampBe,
                grantInclusionProof.index,
                grantInclusionProof.path
            )) {
            revert InvalidPaymentReceipt();
        }
        return authLogId;
    }

    function _verifyCheckpointSignature(
        bytes32 logId,
        uint64 claimedSize,
        ConsistencyReceipt calldata consistencyParts,
        bytes memory detachedPayload,
        LogConfig storage config,
        DelegationProof calldata delegationProof,
        uint256 grant,
        bytes calldata grantData
    ) internal view returns (bytes memory initialRoot) {
        // Rule 5: consistency receipt signature verification.
        // We distinguish (1) the log root key — from grantData (first checkpoint,
        // verify-only) or from storage — and (2) the verifier key — the key that
        // must have signed the consistency receipt.
        // When there is no delegation, the root signs the receipt (verifier == root).
        // When there is delegation, the root signs the delegation; the delegate
        // signs the receipt (verifier == delegate).
        //
        // Dispatch is by **receipt** alg, not root alg: a KS256-root forest still
        // publishes ES256 consistency receipts signed by an ephemeral delegate once
        // the root has authorized that key via a KS256 delegation proof (BYOK).
        _checkDelegationAlgConstraints(grant, delegationProof);
        (bool sizeFound, int64 alg, uint64 signedSize2) = extractAlgorithmAndUintLabel(
            consistencyParts.protectedHeader, LABEL_TREE_SIZE_2
        );
        if (!sizeFound) revert MissingSignedTreeSize();
        _verifySignedTreeSize(signedSize2, claimedSize);

        // NOTICE: verification failures always revert
        if (alg == ALG_ES256) {
            return _verifyCheckpointSignatureES256(
                logId,
                claimedSize,
                consistencyParts,
                detachedPayload,
                config,
                delegationProof,
                grant,
                grantData
            );
        }
        if (alg == ALG_KS256) {
            return _verifyCheckpointSignatureKS256(
                logId,
                claimedSize,
                consistencyParts,
                detachedPayload,
                config,
                delegationProof,
                grant,
                grantData
            );
        }

        revert UnsupportedAlgorithm(alg);
    }

    /// @notice The tree-size-2 the receipt's protected header carries
    ///    (signed, ADR-0066 D5.5) must be the last proof's treeSize2, the
    ///    size the contract stores. The signature covers only the header
    ///    and the accumulator; the proofs' sizes are calldata. Whenever no
    ///    origin peak is folded the fold cannot tell target sizes with the
    ///    same proof shape apart, so without this check a signed first
    ///    checkpoint publishes at any one-peak size (2^64 - 1 included) and
    ///    a signed 7 -> 8 publishes as 7 -> 10, from the same calldata.
    ///    tree-size-1 is not signed and not compared: each proof's base is
    ///    pinned by the fold to the anchored size (verifyConsistencyProofChain),
    ///    which is the only base the contract accepts; the publisher may
    ///    relay or re-base proofs under the head checkpoint's signature.
    ///    Runs before the signature check: a header that fails here is
    ///    never worth verifying, and one that passes is then verified.
    ///    The caller reads alg and tree-size-2 from one walk of the header
    ///    (extractAlgorithmAndUintLabel) and reverts MissingSignedTreeSize
    ///    when the label is absent; this check is the equality.
    /// @dev Labels:
    /// https://github.com/forestrie/protocol/blob/main/decisions/adr-0066-sec-signed-checkpoint-size.md
    function _verifySignedTreeSize(uint64 signedSize2, uint64 claimedSize)
        internal
        pure
    {
        if (signedSize2 != claimedSize) {
            revert ConsistencyReceiptSizeMismatch(claimedSize, signedSize2);
        }
    }

    /// @notice Fail-closed coupling of the grant's alg-policy flag band
    ///    (GF_ALG_MASK, ADR-0008) and the proof's alg-specific data to the
    ///    delegation algorithm actually supplied. A policy flag no
    ///    algorithm consumes, or algData no algorithm interprets, is
    ///    rejected rather than silently dropped — a UV-required grant can
    ///    never be satisfied by an algorithm without a UV concept, and a
    ///    band flag can never be stranded by omitting the delegation.
    function _checkDelegationAlgConstraints(
        uint256 grant,
        DelegationProof calldata delegationProof
    ) internal pure {
        uint256 algFlags =
            grant & GF_ALG_MASK;
        if (delegationProof.signature.length == 0) {
            // No delegation: nothing can consume band flags or algData.
            if (algFlags != 0) {
                revert UnsupportedDelegationPolicyFlags(algFlags);
            }
            if (delegationProof.algData.length != 0) {
                revert UnexpectedDelegationAlgData(delegationProof.algData
                    .length);
            }
            return;
        }
        int64 dalg = extractAlgorithm(delegationProof.protectedHeader);
        if (dalg == ALG_ES256_WEBAUTHN) {
            uint256 unsupported = algFlags & ~GF_REQUIRES_USER_VERIFICATION;
            if (unsupported != 0) {
                revert UnsupportedDelegationPolicyFlags(unsupported);
            }
            // algData shape is validated by the WebAuthn verifier.
            return;
        }
        // ES256 / KS256 (and unknown algs, which fail later in dispatch):
        // no band flags, no algData.
        if (algFlags != 0) {
            revert UnsupportedDelegationPolicyFlags(algFlags);
        }
        if (delegationProof.algData.length != 0) {
            revert UnexpectedDelegationAlgData(delegationProof.algData.length);
        }
    }

    function _verifyCheckpointSignatureES256(
        bytes32 logId,
        uint64 claimedSize,
        ConsistencyReceipt calldata consistencyParts,
        bytes memory detachedPayload,
        LogConfig storage config,
        DelegationProof calldata delegationProof,
        uint256 grant,
        bytes calldata grantData
    ) internal view returns (bytes memory initialRoot) {
        // --- Verifier key: the key that must have signed the consistency receipt. ---
        // With delegation: delegate signed the receipt. Without: root signed it.
        //
        // Root key bytes returned here are **opaque** (20-byte KS256 address or
        // 64-byte ES256 x||y). They are persisted on the first checkpoint only;
        // later checkpoints read rootKey from storage via _checkpointSignersES256.
        (bytes memory rootKey, bytes32 verifierX, bytes32 verifierY) = _checkpointSignersES256(
            logId,
            claimedSize,
            consistencyParts,
            detachedPayload,
            config,
            delegationProof,
            grant,
            grantData
        );

        if (!verifyES256DetachedPayload(
                consistencyParts.protectedHeader,
                consistencyParts.signature,
                detachedPayload,
                verifierX,
                verifierY
            )) {
            revert ConsistencyReceiptSignatureInvalid();
        }
        // Persist the log root key for new logs so future checkpoints can
        // verify delegation against the stored authority. First checkpoint
        // always derives rootKey from grantData + delegation path (verify-only).
        if (config.initializedAt == 0) {
            if (rootLogId == bytes32(0)) {
                // Root authority log: grantData must carry the same bootstrap
                // identity as deployment (opaque bytes; length discriminates alg).
                // Receipt signer match is checked separately in
                // _checkpointSignersES256 (ES256) or via delegation proof (KS256).
                bytes memory bootstrapKey = _getBootstrapKeyBytes();
                if (grantData.length != bootstrapKey.length) {
                    revert GrantDataInvalidKeyLength(grantData.length);
                }
                if (keccak256(grantData) != keccak256(bootstrapKey)) {
                    revert GrantDataMustMatchBootstrap();
                }
                if (grantData.length == 20) {
                    // KS256 bootstrap (Safe/EOA): rootKey is the 20-byte address.
                    // Do not use _es256KeyMatchesBootstrap — ES256 getters are
                    // zeroed on KS256 deployments and (0,0) would false-match.
                    return rootKey;
                }
                // ES256 bootstrap: root must match bootstrap P-256 key
                // (allows curve inverse (x, P-y)); grantData already equals
                // bootstrap bytes from the keccak check above.
                bytes memory gd = grantData;
                bytes32 rootX;
                bytes32 rootY;
                assembly {
                    rootX := mload(add(gd, 32))
                    rootY := mload(add(gd, 64))
                }
                if (!_es256KeyMatchesBootstrap(rootX, rootY)) {
                    revert RootSignerMustMatchBootstrap();
                }
            }
            // Child log first checkpoint: rootKey already resolved from grantData
            // and delegation in _checkpointSignersES256; no bootstrap binding.
            return rootKey;
        }
        return new bytes(0);
    }

    function _verifyCheckpointSignatureKS256(
        bytes32 logId,
        uint64,
        /* claimedSize */
        ConsistencyReceipt calldata consistencyParts,
        bytes memory detachedPayload,
        LogConfig storage config,
        DelegationProof calldata delegationProof,
        uint256,
        /* grant */
        bytes calldata grantData
    ) internal view returns (bytes memory initialRoot) {
        // KS256 **receipts** (consistency Sign1 alg == KS256) never carry
        // delegation: the root must sign each receipt directly. BYOK forests
        // instead keep the root on KS256 for grants/delegation only and publish
        // ES256 receipts via _verifyCheckpointSignatureES256 above.
        if (delegationProof.signature.length > 0) {
            revert DelegationUnsupportedForAlg(ALG_KS256);
        }
        address keyAddr = (rootLogId == bytes32(0) || logId == rootLogId)
            ? _bootstrapKS256Signer()
            : _decodeLogRootKeyKS256(logId);
        if (keyAddr == address(0)) {
            if (config.rootKey.length == 64) {
                // Receipt is KS256 but log root is ES256 — wrong alg for this log.
                revert InconsistentReceiptSignature(ALG_KS256, ALG_ES256);
            }
            if (config.initializedAt != 0) revert LogRootKeyNotSet();
            // First checkpoint: verifier key from grantData (verify-only).
            if (grantData.length != 20) {
                revert GrantDataInvalidKeyLength(grantData.length);
            }
            bytes memory gd = grantData;
            assembly {
                keyAddr := shr(96, mload(add(gd, 32)))
            }
        }
        if (!verifyKS256DetachedPayload(
                consistencyParts.protectedHeader,
                consistencyParts.signature,
                detachedPayload,
                keyAddr
            )) {
            revert ConsistencyReceiptSignatureInvalid();
        }
        if (config.initializedAt == 0) {
            if (rootLogId == bytes32(0)) {
                bytes memory bootstrapKey = _getBootstrapKeyBytes();
                if (grantData.length != bootstrapKey.length) {
                    revert GrantDataInvalidKeyLength(grantData.length);
                }
                if (keccak256(grantData) != keccak256(bootstrapKey)) {
                    revert GrantDataMustMatchBootstrap();
                }
            }
            return abi.encodePacked(keyAddr);
        }
        return new bytes(0);
    }

    /// @notice Resolve log root key and receipt verifier key for ES256 receipts
    ///    (Rule 5). Root key may be ES256 (64 bytes) or KS256 (20 bytes).
    /// @dev Called for every ES256 consistency receipt, including when the log
    ///    root is a KS256 address (BYOK): stored rootKey.length == 20 while
    ///    the receipt and delegate remain ES256.
    /// @return rootKey Opaque root key bytes (64-byte ES256 or 20-byte KS256).
    /// @return verifierX Key that must have signed the receipt (x).
    /// @return verifierY Key that must have signed the receipt (y).
    function _checkpointSignersES256(
        bytes32 logId,
        uint64 claimedSize,
        ConsistencyReceipt calldata consistencyParts,
        bytes memory detachedPayload,
        LogConfig storage config,
        DelegationProof calldata delegationProof,
        uint256 grant,
        bytes calldata grantData
    )
        internal
        view
        returns (bytes memory rootKey, bytes32 verifierX, bytes32 verifierY)
    {
        // WebAuthn delegation policy (PRD passkey-log-custody R1): UV is
        // per-log policy stated by the authority in the grant's native
        // alg-flag band (ADR-0008), not a verifier constant.
        // _checkDelegationAlgConstraints has already rejected the flag
        // for algorithms that cannot honour it. rpIdHash pinning is the
        // same shape of decision but a 32-byte hash does not fit a grant
        // flag; disabled (zero) pending a policy channel — the verifier
        // already supports it.
        bool requireUV = (grant & GF_REQUIRES_USER_VERIFICATION) != 0;
        // Root key from storage, or from grantData on first checkpoint
        // (verify-only; no on-chain recovery). For the root authority log's
        // first checkpoint, grantData must match bootstrap (checked later in
        // _verifyCheckpointSignatureES256).
        (bytes32 rootX, bytes32 rootY) = _decodeLogRootKeyES256(logId);

        if (rootX == bytes32(0) && rootY == bytes32(0)) {
            // ES256 decode returned (0,0): either no rootKey yet, or the log
            // root is KS256 (rootKey.length == 20). An ES256 receipt without
            // delegation on a KS256 log is always inconsistent — BYOK requires
            // a delegation proof binding the ephemeral ES256 delegate.
            if (config.rootKey.length == 20) {
                if (delegationProof.signature.length == 0) {
                    revert InconsistentReceiptSignature(ALG_ES256, ALG_KS256);
                }
                address ksRoot = _decodeLogRootKeyKS256(logId);
                (verifierX, verifierY) =
                    decodeDelegationKeyES256(delegationProof.delegationKey);
                verifyDelegationProofKS256(
                    delegationProof.protectedHeader,
                    delegationProof.mmrStart,
                    delegationProof.mmrEnd,
                    delegationProof.signature,
                    logId,
                    claimedSize > 0 ? claimedSize - 1 : 0,
                    ksRoot,
                    verifierX,
                    verifierY
                );
                return (config.rootKey, verifierX, verifierY);
            }
            if (config.initializedAt != 0) revert LogRootKeyNotSet();

            // First checkpoint: root key from grantData; verify-only (no recovery).
            if (grantData.length == 20) {
                // KS256 root's first checkpoint: root signs delegation (Keccak +
                // ecrecover/ERC-1271), not the receipt. Enables Safe/EOA BYOK
                // from checkpoint 1 without the root ever signing a receipt.
                if (delegationProof.signature.length == 0) {
                    revert InconsistentReceiptSignature(ALG_ES256, ALG_KS256);
                }
                address ksRoot;
                assembly {
                    ksRoot := shr(96, calldataload(grantData.offset))
                }
                (verifierX, verifierY) =
                    decodeDelegationKeyES256(delegationProof.delegationKey);
                verifyDelegationProofKS256(
                    delegationProof.protectedHeader,
                    delegationProof.mmrStart,
                    delegationProof.mmrEnd,
                    delegationProof.signature,
                    logId,
                    claimedSize > 0 ? claimedSize - 1 : 0,
                    ksRoot,
                    verifierX,
                    verifierY
                );
                return (abi.encodePacked(ksRoot), verifierX, verifierY);
            }
            if (grantData.length != 64) {
                revert GrantDataInvalidKeyLength(grantData.length);
            }
            bytes memory gd = grantData;
            assembly {
                rootX := mload(add(gd, 32))
                rootY := mload(add(gd, 64))
            }

            if (delegationProof.signature.length == 0) {
                // No delegation: root must have signed the receipt directly.
                if (!verifyES256DetachedPayload(
                        consistencyParts.protectedHeader,
                        consistencyParts.signature,
                        detachedPayload,
                        rootX,
                        rootY
                    )) {
                    revert ConsistencyReceiptSignatureInvalid();
                }
                return (abi.encodePacked(rootX, rootY), rootX, rootY);
            }

            // Delegation present: root from grantData authorizes delegate;
            // delegate must have signed the receipt (verified below). The
            // root may sign as plain COSE ES256 or as a WebAuthn assertion
            // (passkey root); dispatch is by delegation-proof alg.
            (verifierX, verifierY) =
                decodeDelegationKeyES256(delegationProof.delegationKey);
            verifyDelegationProofP256(
                delegationProof.protectedHeader,
                delegationProof.mmrStart,
                delegationProof.mmrEnd,
                delegationProof.signature,
                delegationProof.algData,
                logId,
                claimedSize > 0 ? claimedSize - 1 : 0,
                rootX,
                rootY,
                verifierX,
                verifierY,
                requireUV,
                bytes32(0)
            );
            return (abi.encodePacked(rootX, rootY), verifierX, verifierY);
        }

        // ES256 root key in storage (64-byte rootKey). Verifier is delegate if
        // delegation present, else root signs the receipt directly.
        rootKey = abi.encodePacked(rootX, rootY);
        if (delegationProof.signature.length > 0) {
            // Note: delegation is verified again on the root auth log's first
            // checkpoint in _verifyCheckpointSignatureES256; harmless duplicate.
            (verifierX, verifierY) =
                decodeDelegationKeyES256(delegationProof.delegationKey);
            verifyDelegationProofP256(
                delegationProof.protectedHeader,
                delegationProof.mmrStart,
                delegationProof.mmrEnd,
                delegationProof.signature,
                delegationProof.algData,
                logId,
                claimedSize > 0 ? claimedSize - 1 : 0,
                rootX,
                rootY,
                verifierX,
                verifierY,
                requireUV,
                bytes32(0)
            );
        } else {
            verifierX = rootX;
            verifierY = rootY;
        }
        return (rootKey, verifierX, verifierY);
    }

    /// @notice Revert if any consistency proof payload array length exceeds
    ///    MAX_HEIGHT (read from calldata; no copy).
    function _validateConsistencyProofBounds(ConsistencyProof[] calldata decodedProofs)
        private
        pure
    {
        for (uint256 i = 0; i < decodedProofs.length; i++) {
            ConsistencyProof calldata p = decodedProofs[i];
            if (p.paths.length > MAX_HEIGHT) {
                revert ProofPayloadExceedsMaxHeight();
            }
            if (p.rightPeaks.length > MAX_HEIGHT) {
                revert ProofPayloadExceedsMaxHeight();
            }
            for (uint256 j = 0; j < p.paths.length; j++) {
                if (p.paths[j].length > MAX_HEIGHT) {
                    revert ProofPayloadExceedsMaxHeight();
                }
            }
        }
    }

    /// @dev True if (qx, qy) is the bootstrap ES256 key or its curve inverse.
    ///    Only valid when _bootstrapAlg() == ALG_ES256; on KS256 deployments
    ///    the ES256 bootstrap getters are zero — never use this for KS256 roots.
    function _es256KeyMatchesBootstrap(bytes32 qx, bytes32 qy)
        internal
        view
        returns (bool)
    {
        if (qx != _bootstrapES256X()) return false;
        uint256 qyU = uint256(qy);
        uint256 eyU = uint256(_bootstrapES256Y());
        return qyU == eyU || qyU == P256_P - eyU;
    }

    /// @notice Decode stored root key for ES256 (64 bytes = P-256 x || y).
    ///    Returns (0,0) when rootKey is absent or KS256 (20 bytes); callers
    ///    must branch on rootKey.length before treating (0,0) as unset.
    function _decodeLogRootKeyES256(bytes32 logId)
        private
        view
        returns (bytes32 keyX, bytes32 keyY)
    {
        bytes memory rk = _logConfigs[logId].rootKey;
        if (rk.length != 64) return (bytes32(0), bytes32(0));
        assembly {
            keyX := mload(add(rk, 32))
            keyY := mload(add(rk, 64))
        }
    }

    /// @notice Decode stored root key for KS256 (20 bytes = address). Returns
    ///    address(0) if rootKey is not 20 bytes (e.g. log uses ES256 key).
    function _decodeLogRootKeyKS256(bytes32 logId)
        private
        view
        returns (address keyAddr)
    {
        bytes memory rk = _logConfigs[logId].rootKey;
        if (rk.length != 20) return address(0);
        assembly {
            keyAddr := shr(96, mload(add(rk, 32)))
        }
    }

    /// @notice Max height bound only; requires derived size (call after proof
    ///    chain).
    function _checkPublishGrantBoundsMaxHeight(
        uint64 size,
        PublishGrant calldata g
    ) private pure {
        if (g.maxHeight != 0 && size > g.maxHeight) {
            revert MaxHeightExceeded(size, g.maxHeight);
        }
    }

    /// @notice Copy log accumulator from storage to memory for free-function
    ///    consistency proof chain (no storage ref in consistencyReceipt.sol).
    function _accumulatorToMemory(LogState storage log)
        private
        view
        returns (bytes32[] memory out)
    {
        uint256 n = log.accumulator.length;
        out = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = log.accumulator[i];
        }
    }

    /// @notice Size must increase (or be initial). Call after proof chain.
    function _validateCheckpointSizeIncrease(bytes32 logId, uint64 size)
        private
        view
    {
        LogState storage log = _logs[logId];
        if (_logConfigs[logId].initializedAt != 0 && size <= log.size) {
            revert SizeMustIncrease(log.size, size);
        }
    }

    /// @notice Accumulator length must match expected peaks for size (MMR
    ///    profile). Call after proof chain. consistentRootsForSizes already
    ///    pins the accumulator shape per proof, so this is defence in depth:
    ///    it cannot fire for a chain that verified.
    function _validateCheckpointAccumulatorLength(
        uint64 size,
        bytes32[] memory accumulator
    ) private pure {
        uint256 expectedPeaks = popcount64(peaksBitmap(size));
        if (accumulator.length != expectedPeaks) {
            revert InvalidAccumulatorLength(expectedPeaks, accumulator.length);
        }
    }

    /// @notice Update log storage and emit CheckpointPublished.
    function _updateLogState(
        bytes32 logId,
        bytes32 grantLogId,
        uint64 size,
        bytes32[] memory accumulator,
        bytes8 grantIDTimestampBe,
        uint64 grantIndex,
        bytes32[] calldata grantPath
    ) private {
        LogState storage log = _logs[logId];
        LogConfig storage config = _logConfigs[logId];

        delete log.accumulator;
        for (uint256 i = 0; i < accumulator.length; i++) {
            log.accumulator.push(accumulator[i]);
        }

        log.size = size;

        emit CheckpointPublished(
            logId,
            grantLogId,
            config.rootKey,
            _msgSender(),
            grantIDTimestampBe,
            uint8(config.kind),
            size,
            accumulator,
            grantIndex,
            grantPath
        );
    }

    /// @notice Returns the message sender (override for meta-tx if needed).
    function _msgSender() internal view virtual returns (address) {
        return msg.sender;
    }
}
