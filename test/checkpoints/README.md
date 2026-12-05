# Univocity checkpoint tests

The suite is split into
functionally grouped contracts:

- **UnivocityTestHelper.sol** — Shared setup, constants, and helpers (deployment,
  PublishGrant, leaf commitment, consistency receipts, inclusion proofs, paths,
  ES256 helpers, `_publishBootstrapAndSecondCheckpoint`). All test contracts
  that need these inherit `UnivocityTestHelper`.

- **Univocity.t.sol** — Main integration suite (UnivocityTest). Uses the helper;
  setUp deploys Univocity and publishes bootstrap + second checkpoint. Holds
  first-checkpoint behaviour, validation, consistency proof reverts, receipt/
  grant decode, ES256 recovery, delegation, and rule3 tests.

- **UnivocityBootstrap.t.sol** — Bootstrap and first-checkpoint tests
  (UnivocityBootstrapTest). Add bootstrap first-checkpoint tests here.

- **UnivocityGrantRequirements.t.sol** — Grant flag and code requirement tests
  (GF_*, GC_*).

- **UnivocityExtend.t.sol** — Second checkpoint and extend tests (size-two
  flow, bootstrap publish, invalid grant does not extend, idtimestamps).

- **UnivocityBounds.t.sol** — maxHeight, minGrowth, and grant-exhausted tests.

- **UnivocityStateAndEvents.t.sol** — getLogState, isLogInitialized, events,
  checkpoint count.

- **UnivocityMisc.t.sol** — Error coverage matrix and similar.

- **UnivocityGrantLogId.t.sol** — Grant log ids: a `logId` or `ownerLogId`
  with a non-zero high 16 bytes reverts `GrantLogIdNotCanonical`, on the
  root's first checkpoint and on inclusion against an owner log, even when
  the grant's leaf is in the owner's log (protocol ADR-0076). Fixtures
  elsewhere derive log ids as `bytes32(uint256(keccak256(name)) >> 128)`,
  a UUID-sized value with a zero high half.

- **UnivocityConsistencyProof.t.sol** — Consistency proof chain shape: every
  proof must start at the anchored size, grow, declare complete MMR
  sizes, and carry paths of the length the draft's `inclusion_proof_path`
  implies. Holds the regression routes for the base-0 / aliased-base /
  chain-break / shrinking-chain / empty-path / peak-count cases plus an
  1→3→4→7 chain. Also the ADR-0066 signed-size cases: the protected
  header's `tree-size-2` must be present (`MissingSignedTreeSize`) and equal
  the last proof's target (`ConsistencyReceiptSizeMismatch`); header
  strictness (canonical key order, duplicates, tags, indefinite lengths, shortest form, full consumption); and the
  first-checkpoint cases in `UnivocityFirstCheckpointSignedSizeTest`.

- **UnivocitySignedSizeGas.t.sol** — Gas of `publishCheckpoint` for the
  first checkpoint and a 1→3 extension under the minimal, the sealer's and a
  padded protected header (`forge test --match-contract SignedSizeGas -vv`).

Consistency-receipt fixtures sign the header `{1: alg, 395: 3,
tree-size-2}` built by `_consistencyProtectedHeader` (encoder in
`test/shared/ConsistencyHeader.sol`, byte-identical to go-merklelog's);
delegation proofs and grant receipts keep alg-only headers.

Fixtures use valid MMR geometry only: valid sizes are 1, 3, 4, 7, 8, 10, 11,
15 … (`indexHeight(size) == 0`); size 2 is not an MMR and the contract rejects
it. The authority log after `_publishBootstrapAndSecondCheckpoint` is at size
3 with accumulator `[hashPosPair64(3, leaf0, leaf1)]`.

Optional future splits (when adding tests or reducing Univocity.t.sol further):
- Receipt/grant decode → `UnivocityReceiptDecode.t.sol`
- Delegation / ES256 recovery → `UnivocityDelegation.t.sol`
