// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title IUnivocityErrors
/// @notice Custom errors for univocity contract
interface IUnivocityErrors {
    // Initialization
    error AlreadyInitialized();
    error NotInitialized();
    error BootstrapLogMustUseSelf();
    error BootstrapLogMustBeAuthLog();
    /// @notice Bootstrap algorithm not supported (use COSE ALG_ES256 or
    ///    ALG_KS256).
    error InvalidBootstrapAlgorithm(int64 alg);
    /// @notice Bootstrap key length invalid for the given alg (KS256 = 20,
    ///    ES256 = 64).
    error InvalidBootstrapKeyLength(int64 alg, uint256 length);
    error FirstCheckpointSizeTooSmall();
    error BootstrapReceiptMustBeFirstEntry();
    /// @notice Root's first checkpoint: grantData (signer key) must match
    ///    bootstrap key to prevent front-running.
    error RootSignerMustMatchBootstrap();
    /// @notice First checkpoint: grantData must be the signer key; length must
    ///    be 20 (KS256) or 64 (ES256).
    error GrantDataInvalidKeyLength(uint256 length);
    /// @notice Root's first checkpoint: grantData bytes must equal bootstrap
    ///    key (wrong key supplied).
    error GrantDataMustMatchBootstrap();
    /// @notice Root's first checkpoint: the root grant's logId is not the
    ///    id derived from this instance's own address (its first 16 bytes,
    ///    left-padded to 32), so a root approved for another instance
    ///    cannot set this one's root.
    error RootLogIdNotDerived(bytes32 expected, bytes32 given);

    // Log state
    error LogNotFound(bytes32 logId);
    /// @notice A proposed tree size does not exceed the size it is measured
    ///    against: the log's anchored size for a checkpoint, and the origin
    ///    size for a consistency fold, which has no split to read between
    ///    equal sizes.
    error SizeMustIncrease(uint64 current, uint64 proposed);
    error InvalidAccumulatorLength(uint256 expected, uint256 actual);
    error InvalidRootKeyLength(uint256 length);
    /// @notice Log has no root key set; only allowed on first checkpoint for
    ///    that log (root key is then taken from grantData and verified).
    error LogRootKeyNotSet();

    // Proofs
    error InvalidConsistencyProof();
    /// @notice A consistency proof declared a base (treeSize1) other than
    ///    the size it follows: the anchored size for the first proof, the
    ///    previous proof's treeSize2 thereafter (FOR-567).
    error ConsistencyBaseMismatch(uint64 expected, uint64 declared);
    /// @notice The receipt's protected header carries no tree-size-2
    ///    (label -65933, ADR-0066). Distinct from a wrong value: an absent
    ///    label is a sealer that does not emit it.
    error MissingSignedTreeSize();
    /// @notice The tree-size-2 carried in the receipt's protected header
    ///    (signed, ADR-0066) differs from the last proof's treeSize2, the
    ///    size the contract would store. Without this the same signed
    ///    header and accumulator would be accepted at every complete size
    ///    sharing the proof shape (any first checkpoint; 7 -> 8 as 7 -> 10).
    error ConsistencyReceiptSizeMismatch(uint64 declared, uint64 signed);
    /// @notice A proof's declared target size (treeSize2) is not a complete
    ///    MMR (size != 2L - popcount(L)), so no MMR has that many nodes.
    error IncompleteTreeSize(uint64 size);
    /// @notice Consistency proof path `peak` (position in the origin
    ///    accumulator) has a length other than the one the two declared
    ///    sizes imply (draft inclusion_proof_path).
    error ConsistencyPathLengthMismatch(
        uint256 peak, uint256 expected, uint256 actual
    );
    /// @notice A proof or origin accumulator count differs from the number
    ///    of origin peaks the declared base size implies.
    error ConsistencyPeakCountMismatch(uint256 expected, uint256 actual);
    /// @notice The supplied rightPeaks count differs from the number of
    ///    target peaks the fold leaves for the prover to supply. Distinct
    ///    from ConsistencyPeakCountMismatch: that one counts the origin
    ///    side, this one the target side, and the two are different
    ///    malformations of a proof.
    error ConsistencyRightPeakCountMismatch(uint256 expected, uint256 actual);
    /// @notice Origin peak `peak` is committed by the same target peak as
    ///    the origin peak before it, but its path proves a different root:
    ///    the supplied siblings are inconsistent.
    error ConsistencyRootMismatch(uint256 peak);
    error InvalidSignatureChain();
    error InvalidReceiptInclusionProof();

    // Grant bounds / payment authorization
    error CheckpointCountExceeded(uint64 current, uint64 limit);
    error MaxHeightExceeded(uint64 size, uint64 maxHeight);
    error ReceiptLogIdMismatch(bytes32 expected, bytes32 actual);

    // ADR-0032 checkpoint COSE / delegation
    /// @notice Delegation proof supplied but algorithm does not support
    ///    delegation (e.g. KS256).
    error DelegationUnsupportedForAlg(int64 alg);
    /// @notice Receipt signed with one algorithm but log configured for another
    ///    (e.g. ES256 receipt for a KS256 log).
    error InconsistentReceiptSignature(int64 algProvided, int64 algLog);
    error InvalidCheckpointCose();
    error MissingDelegationCert();
    error InvalidDelegationSignatureLength(uint256 length);
    error InvalidRecoveryId(uint8 value);
    error RecoveryIdDuplicate();
    error DuplicateRootKeyInDelegation();
    error RecoveredKeyMismatchIncludedKey();
    error MissingRootKeyForRecovery();
    error DelegationSignatureInvalid();
    error DelegationLogIdMismatch();
    error CheckpointIndexOutOfDelegationRange();

    // ALG_ES256_WEBAUTHN delegation (WebAuthn assertion envelope)
    /// @notice WebAuthn assertion envelope malformed: bad
    ///    abi.encode(WebAuthnAuth) shape, short authenticatorData, wrong
    ///    clientDataJSON type, or inconsistent BE/BS flags.
    error InvalidWebAuthnAssertion();
    /// @notice clientDataJSON.challenge is not
    ///    base64url(sha256(Sig_structure)) for the canonical delegation
    ///    payload — the assertion does not bind this delegation.
    error DelegationChallengeMismatch();
    /// @notice Assertion lacks the UP (user present) flag.
    error DelegationUserPresenceRequired();
    /// @notice Log policy requires UV (user verified) but the assertion
    ///    lacks the flag.
    error DelegationUserVerificationRequired();
    /// @notice Log policy pins the relying party and the assertion's
    ///    rpIdHash does not match.
    error DelegationRpIdMismatch();
    /// @notice Grant carries alg-policy flags (GF_ALG_MASK band) that the
    ///    supplied delegation algorithm does not consume — including no
    ///    delegation at all. Rejected so a stated policy is never
    ///    silently dropped (ADR-0008).
    error UnsupportedDelegationPolicyFlags(uint256 unsupported);
    /// @notice DelegationProof.algData supplied for an algorithm that
    ///    defines no elements (ADR-0008).
    error UnexpectedDelegationAlgData(uint256 count);

    // Plan 0014: Receipt of Consistency
    error MissingCheckpointSignerKey();
    error ConsistencyReceiptSignatureInvalid();
    /// @notice A consistency proof array's length exceeds MAX_HEIGHT.
    error ProofPayloadExceedsMaxHeight();
    /// @notice An inclusion path's node height plus its length exceeds 62,
    ///    or its index, 2^64 - 1 or more, has no 64-bit position:
    ///    path_too_long (protocol ADR-0072 D10.4).
    error PathTooLong();

    // Plan 0015: Payment receipt as Receipt of Inclusion
    error InvalidPaymentReceipt();
    /// @notice Grant or request does not match the required values for this
    ///    operation. requiredGrant = GF_* flags; requiredRequest = GC_* (or 0).
    error GrantRequirement(uint256 requiredGrant, uint256 requiredRequest);
    /// @notice A grant's logId or ownerLogId has a non-zero byte in its
    ///    high 16 bytes. A log id is its 16-byte UUID in the low half, the
    ///    high half zero (grant_payload_mismatch, protocol ADR-0076,
    ///    amending ADR-0072 D3). Otherwise a grant's inner-hash preimage
    ///    could begin d2 84 and equal a statement's data-hash input, so
    ///    one leaf would prove both.
    error GrantLogIdNotCanonical(bytes32 logId);
    error MinGrowthNotMet(
        uint64 currentSize, uint64 newSize, uint64 minGrowth
    );
}
