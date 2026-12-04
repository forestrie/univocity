// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

// Shared constants for COSE and CBOR (cosecbor module).
// CBOR major types (RFC 8949); COSE algorithm IDs (RFC 9053).

// === CBOR major types ===
uint8 constant MAJOR_TYPE_UINT = 0;
uint8 constant MAJOR_TYPE_NEGINT = 1;
uint8 constant MAJOR_TYPE_BYTES = 2;
uint8 constant MAJOR_TYPE_STRING = 3;
uint8 constant MAJOR_TYPE_ARRAY = 4;
uint8 constant MAJOR_TYPE_MAP = 5;
uint8 constant MAJOR_TYPE_TAG = 6;
uint8 constant MAJOR_TYPE_SIMPLE = 7;

// === COSE algorithm IDs (ES256 RFC 9053; KS256 private use) ===
int64 constant ALG_ES256 = -7;
int64 constant ALG_KS256 = -65799;
// Private use, adjacent to KS256. Same curve and key type as ES256 but a
// WebAuthn assertion envelope: the authenticator signs
// authenticatorData || SHA256(clientDataJSON), with SHA256(Sig_structure)
// carried as the WebAuthn challenge. A distinct alg (rather than -7 plus a
// flag) keeps unaware verifiers fail-closed: they reject on unknown alg
// instead of attempting a plain ES256 verify that can only fail late.
int64 constant ALG_ES256_WEBAUTHN = -65800;

// === secp256k1 low-s bound (KS256) ===
// (n - 1)/2 for the secp256k1 group order n: the largest s a recovered
// KS256 signature may carry. (r, n - s, v ^ 1) recovers the same address
// as (r, s, v), so without the bound anyone could make a second valid
// signature from any first one. The same value as OpenZeppelin ECDSA's
// bound and go-ethereum's secp256k1halfN. Spec: protocol
// spec/checkpoints-and-receipts.md; vector: protocol
// vectors/fixtures/ks256-low-s.json.
uint256 constant SECP256K1_HALF_N =
    0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

// === Checkpoint receipt protected-header label (ADR-0066) ===
// tree-size-2 of a Receipt of Consistency, carried in the protected header
// so the checkpoint signature covers it. tree-size-1 stays in the
// unprotected consistency proof: the contract takes the base from its own
// anchored size and never from the receipt. Interim private-use value
// derived as COSEPrivateStart (-65535) minus 398, the conceptual
// protected-header slot after vds (395), vdp (396) and 397 (-65932 was
// allotted to tree-size-1 and withdrawn before use). Registry:
// https://github.com/forestrie/protocol/blob/main/spec/label-registry.md
// Decision:
// https://github.com/forestrie/protocol/blob/main/decisions/adr-0066-sec-signed-checkpoint-size.md
int64 constant LABEL_TREE_SIZE_2 = -65933;

// === Protected-header labels and values the contract reads ===
// alg and crit (RFC 9052 section 3.1); vds (COSE Receipts, RFC 9942) and
// 3, the MMR profile's value: requested by draft -01 section 10, not yet
// registered, and the only vds a receipt may carry (protocol ADR-0072 D7).
// Registry:
// https://github.com/forestrie/protocol/blob/main/spec/label-registry.md
int64 constant LABEL_ALG = 1;
int64 constant LABEL_CRIT = 2;
int64 constant LABEL_VDS = 395;
uint64 constant VDS_MMR_SHA256 = 3;

// === Protected-header value nesting (ADR-0072 D6, ADR-0075 D1) ===
// The deepest an item may nest inside a label's value, which is depth 0.
// cosecbor's stepOver holds exactly this many frames, eight in each of the
// two words of scratch space, so a change here is a change there.
uint256 constant MAX_HEADER_VALUE_DEPTH = 16;
