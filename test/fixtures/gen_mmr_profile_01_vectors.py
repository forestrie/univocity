#!/usr/bin/env python3
"""Generate test/fixtures/MmrProfile01Vectors.sol from the protocol's
draft -01 vectors (protocol ADR-0072), vendored unchanged beside this
script:

- leaf_vectors.json: grant fields and the -01 grant leaf at a node index
  (ADR-0072 D1, D3);
- mmr-profile-01.json: its leaf_values (only the rows whose ts-leaf-data
  is 0x01 || idtimestamp, the only form the contract builds) and its
  path_bounds (the 62 bound, D10.4);
- erc7710-statements.json: the publication each statement carries, the
  leaf PublishedEnforcer rebuilds from it.

Source of truth: protocol/vectors/fixtures/, pinned by
protocol/vectors/SHA256SUMS. This script never edits a vector; it reads
the vendored JSON and prints a Solidity library. Foundry's fs_permissions
do not include test/, so vectors are baked into Solidity source, as
gen_kat39_vectors.py does for KAT-39.

Usage:
    python3 test/fixtures/gen_mmr_profile_01_vectors.py \
        > test/fixtures/MmrProfile01Vectors.sol
"""

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = ("leaf_vectors.json", "mmr-profile-01.json", "erc7710-statements.json")


def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def b32(h: str, pad_left: bool = False) -> str:
    """A hex string of at most 32 bytes as a bytes32 literal; pad_left puts
    a shorter value in the low bytes (a 16-byte log id), as the grant leaf
    format does."""
    assert len(h) % 2 == 0 and len(h) <= 64, h
    if pad_left:
        h = h.rjust(64, "0")
    assert len(h) == 64, f"expected 32 bytes, got {len(h) // 2}: {h}"
    return f"0x{h}"


def b8(h: str) -> str:
    assert len(h) == 16, f"expected 8 bytes, got {len(h) // 2}: {h}"
    return f"bytes8(0x{h})"


def load(name: str):
    raw = (HERE / name).read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def emit_grant_leaves(rows, out):
    out.append(
        "    function grantLeaves() internal pure "
        "returns (GrantLeafVector[] memory v) {"
    )
    out.append(f"        v = new GrantLeafVector[]({len(rows)});")
    for i, r in enumerate(rows):
        flags = r["grant_flags_hex"]
        assert len(flags) <= 16, flags
        ts = r["ts_leaf_data_hex"]
        assert ts == "01" + r["idtimestamp_hex"], r["description"]
        out.append(
            f"        v[{i}] = GrantLeafVector({{"
            f'name: "{esc(r["description"])}", '
            f"logId: {b32(r['log_id_hex'], pad_left=True)}, "
            f"grant: 0x{flags or '0'}, "
            f"maxHeight: {r['max_height']}, "
            f"minGrowth: {r['min_growth']}, "
            f"ownerLogId: {b32(r['owner_log_id_hex'], pad_left=True)}, "
            f'grantData: hex"{r["grant_data_hex"]}", '
            f"mmrIndex: {r['mmr_index']}, "
            f"idtimestamp: {b8(r['idtimestamp_hex'])}, "
            f"inner: {b32(r['expected_inner_hex'])}, "
            f"leaf: {b32(r['expected_leaf_hex'])}"
            f"}});"
        )
    out.append("    }")


def emit_leaf_values(rows, out):
    # Only Forestrie ts-leaf-data (0x01 || idtimestamp, ADR-0072 D1): the
    # contract never builds a leaf with any other. The empty ts-leaf-data
    # rows are for the generic primitives.
    rows = [
        r for r in rows
        if len(r["ts_leaf_data_hex"]) == 18 and r["ts_leaf_data_hex"][:2] == "01"
    ]
    out.append(
        "    function leafValues() internal pure "
        "returns (LeafValueVector[] memory v) {"
    )
    out.append(f"        v = new LeafValueVector[]({len(rows)});")
    for i, r in enumerate(rows):
        out.append(
            f"        v[{i}] = LeafValueVector({{"
            f'name: "{esc(r["name"])}", '
            f"mmrIndex: {r['mmr_index']}, "
            f"idtimestamp: {b8(r['ts_leaf_data_hex'][2:])}, "
            f"entryDigest: {b32(r['entry_digest_hex'])}, "
            f"leaf: {b32(r['leaf_hex'])}"
            f"}});"
        )
    out.append("    }")


def emit_path_bounds(rows, out):
    out.append(
        "    function pathBounds() internal pure "
        "returns (PathBoundVector[] memory v) {"
    )
    out.append(f"        v = new PathBoundVector[]({len(rows)});")
    for i, r in enumerate(rows):
        expect = r["expect"]
        accept = expect["result"] == "accept"
        out.append("        {")
        path = r["path_hex"]
        out.append(f"            bytes32[] memory path = new bytes32[]({len(path)});")
        for k, h in enumerate(path):
            out.append(f"            path[{k}] = {b32(h)};")
        root = b32(expect["root_hex"]) if accept else "bytes32(0)"
        out.append(
            f"            v[{i}] = PathBoundVector({{"
            f'name: "{esc(r["name"])}", '
            f"index: {r['index']}, "
            f"node: {b32(r['node_hex'])}, "
            f"path: path, "
            f"accept: {'true' if accept else 'false'}, "
            f"root: {root}, "
            f'reason: "{esc(expect.get("reason", ""))}"'
            f"}});"
        )
        out.append("        }")
    out.append("    }")


def emit_publications(rows, out):
    rows = [r for r in rows if "publication" in r]
    out.append(
        "    function publications() internal pure "
        "returns (PublicationVector[] memory v) {"
    )
    out.append(f"        v = new PublicationVector[]({len(rows)});")
    for i, r in enumerate(rows):
        p = r["publication"]
        assert p["ts_leaf_data_hex"] == "01" + p["idtimestamp_hex"], r["name"]
        out.append(
            f"        v[{i}] = PublicationVector({{"
            f'name: "{esc(r["name"])}", '
            f'prefix: hex"{p["prefix_hex"]}", '
            f'suffix: hex"{p["suffix_hex"]}", '
            f"delegationHash: {b32(p['delegation_hash_hex'])}, "
            f"mmrIndex: {p['mmr_index']}, "
            f"idTimestamp: 0x{p['idtimestamp_hex']}, "
            f"entryDigest: {b32(p['entry_digest_hex'])}, "
            f"leaf: {b32(p['leaf_hex'])}"
            f"}});"
        )
    out.append("    }")


def main():
    missing = [n for n in SOURCES if not (HERE / n).exists()]
    if missing:
        print(f"error: {', '.join(missing)} not found in {HERE}", file=sys.stderr)
        sys.exit(1)
    leaf_vectors, leaf_sha = load("leaf_vectors.json")
    profile, profile_sha = load("mmr-profile-01.json")
    statements, statements_sha = load("erc7710-statements.json")

    out = []
    out.append("// SPDX-License-Identifier: Apache-2.0")
    out.append("pragma solidity ^0.8.24;")
    out.append("")
    out.append("// GENERATED FILE. DO NOT EDIT BY HAND.")
    out.append("// Generated by test/fixtures/gen_mmr_profile_01_vectors.py from the")
    out.append("// vendored draft -01 vectors (protocol ADR-0072):")
    out.append(f"//   test/fixtures/leaf_vectors.json sha256: {leaf_sha}")
    out.append(f"//   test/fixtures/mmr-profile-01.json sha256: {profile_sha}")
    out.append(f"//   test/fixtures/erc7710-statements.json sha256: {statements_sha}")
    out.append("// Upstream: protocol/vectors/fixtures/, pinned by")
    out.append("// protocol/vectors/SHA256SUMS. Regenerate with:")
    out.append("//   python3 test/fixtures/gen_mmr_profile_01_vectors.py "
               "> test/fixtures/MmrProfile01Vectors.sol")
    out.append("")
    out.append("/// @notice Baked-in draft -01 vectors. Every row is copied unchanged")
    out.append("///    from the pinned JSON; a row this generator cannot reproduce is")
    out.append("///    a generator bug, never a reason to hand-edit a row.")
    out.append("library MmrProfile01Vectors {")
    out.append("    /// @notice A grant's fields and its -01 leaf at `mmrIndex`")
    out.append("    ///    (leaf_vectors.json). Log ids are 16 bytes, left-padded.")
    out.append("    struct GrantLeafVector {")
    out.append("        string name;")
    out.append("        bytes32 logId;")
    out.append("        uint256 grant;")
    out.append("        uint64 maxHeight;")
    out.append("        uint64 minGrowth;")
    out.append("        bytes32 ownerLogId;")
    out.append("        bytes grantData;")
    out.append("        uint64 mmrIndex;")
    out.append("        bytes8 idtimestamp;")
    out.append("        bytes32 inner;")
    out.append("        bytes32 leaf;")
    out.append("    }")
    out.append("")
    out.append("    /// @notice leaf_value(mmrIndex, 0x01 || idtimestamp, entryDigest)")
    out.append("    ///    (mmr-profile-01.json leaf_values, Forestrie rows only).")
    out.append("    struct LeafValueVector {")
    out.append("        string name;")
    out.append("        uint64 mmrIndex;")
    out.append("        bytes8 idtimestamp;")
    out.append("        bytes32 entryDigest;")
    out.append("        bytes32 leaf;")
    out.append("    }")
    out.append("")
    out.append("    /// @notice A path checked against the 62 bound, then walked")
    out.append("    ///    (mmr-profile-01.json path_bounds).")
    out.append("    struct PathBoundVector {")
    out.append("        string name;")
    out.append("        uint256 index;")
    out.append("        bytes32 node;")
    out.append("        bytes32[] path;")
    out.append("        bool accept;")
    out.append("        bytes32 root; // valid when accept")
    out.append('        string reason; // "path_too_long" when !accept')
    out.append("    }")
    out.append("")
    out.append("    /// @notice A statement's publication: the leaf PublishedEnforcer")
    out.append("    ///    rebuilds (erc7710-statements.json statements[].publication).")
    out.append("    struct PublicationVector {")
    out.append("        string name;")
    out.append("        bytes prefix;")
    out.append("        bytes suffix;")
    out.append("        bytes32 delegationHash;")
    out.append("        uint256 mmrIndex;")
    out.append("        uint64 idTimestamp;")
    out.append("        bytes32 entryDigest;")
    out.append("        bytes32 leaf;")
    out.append("    }")
    out.append("")
    emit_grant_leaves(leaf_vectors, out)
    out.append("")
    emit_leaf_values(profile["leaf_values"], out)
    out.append("")
    emit_path_bounds(profile["path_bounds"], out)
    out.append("")
    emit_publications(statements["statements"], out)
    out.append("}")
    out.append("")
    print("\n".join(out))


if __name__ == "__main__":
    main()
