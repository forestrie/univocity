"""Required environment variables for the Safe scripts (standard library only)."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping


def require_env(name: str, what: str, env: Mapping[str, str] | None = None) -> str:
    """Return the variable's value, or exit 2 saying what it must name.

    The Safe scripts take no default for the batch file or the Safe
    transaction hash: a default would re-propose or re-execute whatever
    instance it names, such as the committed -00 deploy batch.
    """
    value = (os.environ if env is None else env).get(name, "")
    if not value:
        print(f"{name} is required: {what}", file=sys.stderr)
        raise SystemExit(2)
    return value
