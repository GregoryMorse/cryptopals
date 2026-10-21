"""Check that ordinary Python/C# SEA calls take the certified route."""

from __future__ import annotations

import json
import subprocess
import sys

from _common import ROOT, build_csharp_harness, entrypoint

CSHARP = r"""using Cryptopals.Set8;
bool rejectedComposite = false;
try { SeaPointCount.Count(1, 1, 9); }
catch (ArgumentException) { rejectedComposite = true; }
if (!rejectedComposite)
    throw new ArithmeticException("Composite characteristic was accepted.");
var result = SeaPointCount.Count(2, 3, 1009);
if (result.Order != 1068 ||
    result.SchoofCrossChecks != result.Observations.Length ||
    result.PointAttempts != 0 || result.MatchingWork != 0 ||
    !SeaPointCount.VerifyCertifiedCount(result))
    throw new ArithmeticException("Default SEA route did not certify its result.");
var changed = (SeaPrimeObservation[])result.Observations.Clone();
changed[0] = changed[0] with { Candidates = [] };
if (SeaPointCount.VerifyCertifiedCount(result with { Trace = result.Trace + 1 }) ||
    SeaPointCount.VerifyCertifiedCount(result with { Order = result.Order + 1 }) ||
    SeaPointCount.VerifyCertifiedCount(result with { Observations = changed }))
    throw new ArithmeticException("Tampered SEA transcript was accepted.");
var fast = SeaPointCount.Count(2, 3, 1009, verifyObservations: false);
if (fast.Order != result.Order || fast.SchoofCrossChecks != 0)
    throw new ArithmeticException("Explicit fast SEA route disagreed.");
Console.WriteLine("C# certified default and explicit fast SEA passed.");
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.sea import count_points_sea

    certified = count_points_sea(2, 3, 1009)
    fast = count_points_sea(2, 3, 1009, verify_observations=False)
    assert certified.order == fast.order == 1068
    assert certified.schoof_cross_checks == len(certified.observations)
    assert certified.point_attempts == certified.matching_work == 0
    assert fast.schoof_cross_checks == 0
    assembly, environment = build_csharp_harness("sea-certified-default", CSHARP)
    subprocess.run(["dotnet", str(assembly)], cwd=ROOT, env=environment, check=True)
    project = ROOT / "CSharp/Cryptopals.Education.csproj"
    for command in (
        [
            "dotnet",
            "restore",
            str(project),
            "--configfile",
            str(ROOT / "CSharp/NuGet.Config"),
        ],
        ["dotnet", "build", "--no-restore", str(project)],
    ):
        result = subprocess.run(
            command, cwd=ROOT, env=environment, capture_output=True, text=True
        )
        if result.returncode:
            raise RuntimeError(
                f"{' '.join(command)} failed with exit {result.returncode}:\n"
                f"{(result.stdout + result.stderr)[-3000:]}"
            )
    runner = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    for options in ((), ("--fast",), ("--integer",), ("--fast", "--integer")):
        commands = (
            [sys.executable, "-m", "Python.Set8.sea", "1009", "2", "3", *options],
            ["dotnet", str(runner), "--sea-count", "1009", "2", "3", *options],
        )
        reports = [
            json.loads(
                subprocess.run(
                    command,
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
            )
            for command in commands
        ]
        assert reports[0] == reports[1], options
        assert reports[0]["order"] == "1068"
        assert reports[0]["certified"] == ("--fast" not in options)
    print("Python certified default and explicit fast SEA passed.")
    print("Four Python/C# SEA CLI modes agree on the complete report.")


if __name__ == "__main__":
    entrypoint(main)
