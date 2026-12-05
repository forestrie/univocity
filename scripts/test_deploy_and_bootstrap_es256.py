"""Tests for deploy_and_bootstrap_es256.py."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "deploy_and_bootstrap_es256.py"


class DeployAndBootstrapEs256Test(unittest.TestCase):
    def test_refuses_a_root_log_id_before_deploying(self) -> None:
        # Deploy would need RPC_URL and keys; the refusal comes first, so
        # no deploy is attempted and nothing is funded.
        # Minimal env: RPC_URL and keys must not reach the subprocess, so a
        # regressed refusal cannot broadcast a funded deploy.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "ROOT_LOG_ID": "0x" + "00" * 15 + "01" + "00" * 16,
        }
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("ROOT_LOG_ID is set", proc.stderr)
        self.assertNotIn("IMUTABLE_UNIVOCITY_ADDRESS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
