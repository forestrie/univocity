# ES256 ImutableUnivocity (Base Sepolia)

Direct EOA deploy + P-256 root bootstrap (no Safe).

## -00 deployment

This instance runs the MMR profile -00 contracts, and stays for -00 logs.
Its root log id, `keccak256("authority-log")`, has a non-zero high half,
which the -01 contracts refuse (`GrantLogIdNotCanonical`, protocol
ADR-0076), so a -01 instance takes a new root log id.

| Field | Value |
|-------|-------|
| **ImutableUnivocity** | `0xb5906A91eF30dA435Ff13d27619Bc6F76282d19D` |
| **Bootstrap** | `ALG_ES256` + 64-byte x‖y from `BOOTSTRAP_PEM_ES256` |
| **Authority logId** | `0x6d6c21779ef147a886fbd629b0fa9fe6bf4de826e8cdc2bfe67c134ddfc725c1` |
| **E2E genesis log UUID** | `b5906a91-ef30-da43-5ff1-3d27619bc6f7` |

## Root log id

`BootstrapEs256Root` and `BuildEs256RootBootstrap` derive the root log id
from the instance address: its first 16 bytes, left-padded with zeros to
32, the forest's genesis log id. Each -01 instance has its own. If
`ROOT_LOG_ID` is set, the scripts refuse it unless it equals that
derivation (`RootLogIdNotDerived`).

## Root bound to the instance

The -00 instance above predates this check. The root receipt names no instance, and `publishCheckpoint` is open to
any caller, but the contract binds the root to the instance: on its
first checkpoint it refuses a root grant whose log id is not derived
from its own address (`RootLogIdNotDerived`; protocol
[spec/log-authority-and-grants.md](https://github.com/forestrie/protocol/blob/main/spec/log-authority-and-grants.md) section 1.1).
A root signed for one instance therefore bootstraps that instance and
no other, so instances may share a bootstrap key, and deploy and
bootstrap can be separate steps.

## One-shot deploy + bootstrap

```bash
cd univocity
doppler run --project univocity --config dev -- task deploy:imutable:es256
```

The root log id is derived from the deployed address, so the task needs no
`ROOT_LOG_ID` and refuses to start if one is set.

Or step-by-step:

```bash
doppler run --project univocity --config dev -- python3 scripts/deploy_imutable_es256.py
export IMUTABLE_UNIVOCITY_ADDRESS=0x…   # from deploy output
doppler run --project univocity --config dev -- python3 scripts/bootstrap_es256_root.py
```

Gas payer: `DEPLOY_KEY` when balance ≥ 0.0008 ETH, else `BOOTSTRAP_MULTISIG_SIGNER`.

## Doppler secrets (canopy + univocity dev)

The -00 instance's values:

| Secret | Value |
|--------|-------|
| `E2E_UNIVOCITY_ADDRESS_ES256_BOOTSTRAP` | `0xb5906A91eF30dA435Ff13d27619Bc6F76282d19D` |
| `E2E_UNIVOCITY_GENESIS_LOG_ID_ES256` | `b5906a91-ef30-da43-5ff1-3d27619bc6f7` |

## Artifacts

- `root-bootstrap-payload-<chainId>-<instance>.json` — reference calldata,
  one per instance (`WRITE_ES256_BOOTSTRAP=true` with
  `BuildEs256RootBootstrap`). The name carries the instance, so a run
  never replaces another instance's record.

## Related

KS256 Safe deployment: [../safe/README.md](../safe/README.md)
