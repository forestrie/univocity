"""Tests for the Safe scripts' required variables (no default batch)."""

from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

from required_env import require_env  # noqa: E402


class RequireEnvTest(unittest.TestCase):
    def test_returns_the_value_when_set(self) -> None:
        env = {"SAFE_BATCH_JSON": "deployments/safe/x.json"}
        self.assertEqual(
            require_env("SAFE_BATCH_JSON", "a batch", env),
            "deployments/safe/x.json",
        )

    def test_exits_2_naming_the_variable_when_unset_or_empty(self) -> None:
        for env in ({}, {"SAFE_BATCH_JSON": ""}):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                require_env("SAFE_BATCH_JSON", "a batch", env)
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("SAFE_BATCH_JSON is required", err.getvalue())

    def test_the_scripts_require_instead_of_defaulting(self) -> None:
        # The scripts import third-party packages the CI step does not
        # install, so they are checked as source rather than run.
        for name, variables in (
            ("propose_safe_batch.py", ["SAFE_BATCH_JSON"]),
            ("propose_safe_imutable_batch.py", ["SAFE_BATCH_JSON"]),
            ("execute_safe_tx.py", ["SAFE_BATCH_JSON", "SAFE_TX_HASH"]),
        ):
            source = (SCRIPTS / name).read_text()
            self.assertNotIn("DEFAULT_", source, name)
            self.assertNotIn("84532-safe-0x", source, name)
            # The -00 deploy tx hash, as a fallback under any name.
            self.assertNotIn("e7b4e2223bd8", source, name)
            for var in variables:
                self.assertRegex(
                    source, rf'require_env\(\s*"{var}"', name
                )
                self.assertNotRegex(
                    source, rf'environ\.get\(\s*"{var}"\s*,', name
                )


if __name__ == "__main__":
    unittest.main()
