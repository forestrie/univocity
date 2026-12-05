# Safe ImutableUnivocity batches (Base Sepolia)

Safe: `0x1528b86ff561f617602356efdbD05908a07AA788`

## -00 deployment (KS256 delegation bytecode)

This instance runs the MMR profile -00 contracts, and stays for -00 logs.
Its root log id, `keccak256("authority-log")`, has a non-zero high half,
which the -01 contracts refuse (`GrantLogIdNotCanonical`, protocol
ADR-0076), so a -01 instance takes a new root log id.

| Field | Value |
|-------|-------|
| **ImutableUnivocity** | `0x7A4E8ad88D6Df29FEBEc0d546d148Ed4bea8Cb94` |
| **CREATE2 salt** | `0x6aefb883198035ed3c88018a2c2d368a1f9ce214275897147f40b6eadd4e65b3` |
| **Bootstrap** | `ALG_KS256` + Safe address |
| **Authority logId** | `0x6d6c21779ef147a886fbd629b0fa9fe6bf4de826e8cdc2bfe67c134ddfc725c1` |

## Safe execution order

1. **Deploy** — write the instance's deploy batch, propose it with
   `scripts/propose_safe_imutable_batch.py`, then sign/execute. The batch
   file is per instance; `SAFE_BATCH_JSON` and `SAFE_TX_HASH` have no
   default, so a run never re-proposes the -00 batch:

   ```bash
   cd univocity
   WRITE_SAFE_BATCH=true forge script \
     script/GenerateSafeImutableUnivocityBatch.s.sol:GenerateSafeImutableUnivocityBatch \
     --chain-id 84532
   SAFE_BATCH_JSON=deployments/safe/imutable-univocity-84532-<instance>-safe-0x1528….json \
     doppler run --project univocity --config dev -- python3 scripts/propose_safe_imutable_batch.py
   ```

   - **Safe UI** (if queue loads): [open Safe](https://app.safe.global/home?safe=basesep:0x1528b86ff561f617602356efdbD05908a07AA788)
   - **CLI** (owner key in `PRIVATE_KEY`, RPC from Doppler):

     ```bash
     cd univocity
     source .venv/bin/activate
     export PRIVATE_KEY=0x…   # must be a Safe owner key
     SAFE_TX_HASH=0x… \
       doppler run --project univocity --config dev -- python3 scripts/execute_safe_tx.py
     ```

     **New flows:** use `univocity-tools` `deployer deploy approve` (see
     `task imutable-deploy:default` and `.github/workflows/deploy-imutable.yml`).
     The Python script remains for legacy batches only.

     Required env: `SAFE_TX_HASH`, the safeTxHash the proposer printed.
     Optional env: `SAFE_TX_SOURCE=batch` (rebuild from `SAFE_BATCH_JSON`
     instead of the TX service), `DRY_RUN=1` (simulate only),
     `CONFIRM_ONLY=1` (post signature to TX service without executing).
2. **Bootstrap** — after deploy confirms on-chain, build the batch for the
   instance, then propose it with `scripts/propose_safe_batch.py`, and
   execute **SignMessageLib** (delegatecall) then **publishCheckpoint** in
   nonce order:

   ```bash
   cd univocity
   export IMUTABLE_UNIVOCITY_ADDRESS=0x…   # the deployed instance
   WRITE_SAFE_BATCH=true forge script \
     script/BuildSafeRootBootstrap.s.sol:BuildSafeRootBootstrap --chain-id 84532
   SAFE_BATCH_JSON=deployments/safe/imutable-univocity-bootstrap-84532-<instance>-safe-0x1528….json \
     doppler run --project univocity --config dev -- python3 scripts/propose_safe_batch.py
   ```

   `SAFE_BATCH_JSON` has no default. To rehearse the batch on a fork
   first, run `test/checkpoints/SafeRootBootstrapFork.t.sol` with
   `RPC_URL`, `SAFE_OWNER_PRIVATE_KEY` and `IMUTABLE_UNIVOCITY_ADDRESS`
   set.

Do not propose bootstrap until `cast code <instance>` is non-empty.

## Root log id

`BuildSafeRootBootstrap` derives the root log id from the instance
address: its first 16 bytes, left-padded with zeros to 32 (`UUID` form
`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, the forest's genesis log id). Each
-01 instance has its own. If `ROOT_LOG_ID` is set, the script refuses it
unless it equals that derivation (`RootLogIdNotDerived`). The receipt hash the
Safe approves depends on the root log id (derived from the instance
address), the Safe and the protected header. It is per instance, and fixed
once the address is predicted.

## Replay between deploy and bootstrap

The root receipt names no instance, and `publishCheckpoint` is open to
any caller. A bootstrap approval or signature already made for one
instance, and for a signer another instance shares, can be sent to that
other instance while it is deployed and not yet bootstrapped. It then
fixes that instance's set-once root at the wrong log id, and its own
bootstrap reverts. Safe `signMessage` approvals are permanent, so the
window does not close.

Bootstrap each instance straight after its deploy, and leave no
deployed instance un-bootstrapped while another instance's approval is
public.

That is the whole mitigation on this path, and it leaves a gap. The
deploy batch CALLs Safe's CreateCall, so the CREATE2 deployer is the
public CreateCall contract, not the Safe. The deploy data and the salt
are public (the batch is posted to the Safe Transaction Service before
the owners sign, and the default salt can be computed by anyone), so
anyone can deploy the instance first and publish another instance's
approved root to it in one transaction. There is then no window to
bootstrap in, and redeploying with a new salt fails the same way each
time the new batch is proposed. The ES256 path deploys by CREATE from
an EOA and does not have this gap; the redeploy remedy of V48 holds
there only. V48 accepts the replay for the -01 Base Sepolia deploys,
and the single-MultiSend fix (FOR-790) is still a CALL to CreateCall,
so it has the same gap until the deploy stops being open to anyone.

## Artifacts

The builders write one file per instance; the name carries the instance
address, so a run never replaces another instance's record:

- `imutable-univocity-<chainId>-<instance>-safe-<safe>.json` — CREATE2
  deploy batch (`GenerateSafeImutableUnivocityBatch`)
- `imutable-univocity-bootstrap-<chainId>-<instance>-safe-<safe>.json` —
  root auth bootstrap, 2 txs (`BuildSafeRootBootstrap`)
- `root-bootstrap-payload-<chainId>-<instance>.json` — calldata / receipt
  hash reference (`BuildSafeRootBootstrap`)

The -00 records, kept as they are and never reused (the payload's
`publishCheckpoint` selector, `0x87ce4c61`, is not the current one):

- `imutable-univocity-84532-safe-0x1528….json` — CREATE2 deploy batch
- `imutable-univocity-bootstrap-84532-safe-0x1528….json` — root auth bootstrap (2 txs)
- `root-bootstrap-payload-84532.json` — calldata / receipt hash reference

## Superseded

Legacy ImutableUnivocity (no KS256 delegation): `0x611dd70B2D36c87B29878089eD8a7aDc68E4441B`
