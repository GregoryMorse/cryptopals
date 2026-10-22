"""Optional PARI/GP reference route for rigorous primality decisions.

The independent in-repository routes are Miller--Rabin for fresh prime search
and recursive Lucas certificates for the fixed primes that have them. This
adapter invokes GP's proven ``isprime``, never its probable-prime interface.
"""

from __future__ import annotations

import subprocess
from os import PathLike


def is_prime_proven(
    value: int, *, executable: str | PathLike[str] = "gp", timeout: float = 300.0
) -> bool:
    """Ask PARI/GP to prove primality; raise if no decision is obtained."""
    if value < 2:
        return False
    if timeout <= 0:
        raise ValueError("PARI/GP timeout must be positive")
    try:
        result = subprocess.run(
            [str(executable), "-q", "-f"],
            input=f"print(isprime({value}, 0));\nquit();\n",
            text=True,
            encoding="ascii",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"PARI/GP executable not found: {executable}") from exc
    if result.returncode != 0 or result.stdout.strip() not in ("0", "1"):
        raise RuntimeError(
            "PARI/GP isprime did not return a valid decision "
            f"(exit {result.returncode})"
        )
    return result.stdout.strip() == "1"
