"""Check complete manual/reference subgroup recovery in both host languages."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, build_csharp_harness, entrypoint, modern_csharp_sources

sys.path.insert(0, str(ROOT))

from Python.Set8 import Solution8_57 as solution  # noqa: E402

HARNESS = r"""using System.Text.Json;
using Cryptopals.Set8;
foreach (var secret in new[] { System.Numerics.BigInteger.Zero, System.Numerics.BigInteger.One,
    Solution8_57.Secret, Solution8_57.Q - 1 }) {
    var manual = Solution8_57.Solve(secret, true);
    var reference = Solution8_57.Solve(secret, false);
    if (manual.Recovered != reference.Recovered ||
        !manual.Residues.SequenceEqual(reference.Residues) ||
        !manual.Moduli.SequenceEqual(reference.Moduli) ||
        manual.TagComparisons != reference.TagComparisons)
        throw new ArithmeticException("Subgroup routes disagree.");
    Console.WriteLine(JsonSerializer.Serialize(new {
        secret = secret.ToString(), recovered = manual.Recovered.ToString(),
        product = manual.ModulusProduct.ToString(),
        moduli = manual.Moduli.Select(x => (int)x).ToArray(),
        residues = manual.Residues.Select(x => (int)x).ToArray(),
        tagComparisons = manual.TagComparisons
    }));
}
foreach (bool manual in new[] { false, true }) {
    byte[] expected = Protocol.Mac(Protocol.Encode(1, manual), manual);
    int first = Solution8_57.RecoverResidue(_ => expected, 3, manual);
    if (first != 0 || Protocol.Equal(expected, expected[..^1], manual))
        throw new ArithmeticException("First-match/length controls failed.");
}
return 0;
"""


def main() -> None:
    sources = [
        "scripts/check_subgroup57_routes.py",
        "Python/Set8/Solution8_57.py",
        "Python/Set8/number_theory.py",
        "Python/Set8/protocol.py",
        "Python/Set5/arithmetic.py",
        "Python/Set5/sha256_manual.py",
        *(path.relative_to(ROOT).as_posix() for path in modern_csharp_sources()),
    ]
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources}
    assembly, environment = build_csharp_harness("subgroup57-host-parity", HARNESS)
    result = subprocess.run(
        ["dotnet", str(assembly)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    cases = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    assert len(cases) == 4
    for case in cases:
        secret = int(case["secret"])
        print(f"CHECK complete Python manual/reference recovery: {secret}", flush=True)
        manual = solution.solve(secret, manual=True)
        assert manual == solution.solve(secret, manual=False)
        assert manual.recovered == secret == int(case["recovered"])
        assert manual.modulus_product == int(case["product"]) > solution.Q
        assert manual.moduli == tuple(case["moduli"])
        assert manual.residues == tuple(case["residues"])
        assert manual.tag_comparisons == case["tagComparisons"] <= 268069
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == value
        for name, value in pins.items()
    ), "Host sources changed during verification"
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "sourceSha256": pins,
        "testedHarnessSha256": sha256(assembly.read_bytes()).hexdigest(),
        "pairedCompleteCases": cases,
        "maximumTagComparisons": 268069,
        "oracleQueriesPerCase": 12,
        "scope": (
            "Full handwritten arithmetic/encoding/SHA-256/HMAC/comparison route "
            "and efficient reference recoveries, both hosts; official secret, "
            "zero, one and Q-1, with final public verification. "
            "No cryptographic randomness or collision-resistance claim."
        ),
    }
    (ROOT / "docs/benchmarks/subgroup57-host-routes.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print("PASS four complete paired subgroup recoveries in both languages")


if __name__ == "__main__":
    entrypoint(main)
