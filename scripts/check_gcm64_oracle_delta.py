"""Check the C# truncated-GCM oracle against stateless field effects."""

import subprocess

from _common import ROOT, build_csharp_harness, entrypoint

PROGRAM = """using Cryptopals.Set8;
Set8Checks.CheckTruncatedOracleDeltaCache();
Console.WriteLine("C# truncated-GCM oracle delta cache matches stateless effects.");
"""


def main() -> None:
    assembly, environment = build_csharp_harness("gcm64-oracle-delta", PROGRAM)
    subprocess.run(["dotnet", str(assembly)], cwd=ROOT, env=environment, check=True)


if __name__ == "__main__":
    entrypoint(main)
