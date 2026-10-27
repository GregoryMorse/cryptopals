"""Cross-check only manual integer arithmetic used by the curve counter.

Native methods and CRT statements are copied literally from current sources.
Universal work bounds live in Lean; this deterministic matrix checks their
arithmetic models against both hosts, including failure and boundary cases.
"""

# Source fragments and the isolated C# harness retain native formatting.
# ruff: noqa: E501

from __future__ import annotations

import ast
import json
import math
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint

sys.path.insert(0, str(ROOT))
from Python.Set8.number_theory import integer_sqrt_manual, inverse  # noqa: E402

MODULES = (
    "SchoofCrtInverseWork",
    "SchoofCrtStepWork",
    "SchoofCrtLoopWork",
    "SchoofCrtRecoveryWork",
    "ManualSquareRootBitWork",
)
SOURCES = (
    "scripts/check_schoof_integer_work.py",
    "Python/Set8/number_theory.py",
    "Python/Set8/schoof.py",
    "CSharp/Set8/NumberTheory.cs",
    "CSharp/Set8/OrderCertificate.cs",
    "CSharp/Set8/Schoof.cs",
    "lean/EuclidInverseWork.lean",
    "lean/ManualIntegerSquareRoot.lean",
) + tuple(f"lean/{name}.lean" for name in MODULES)


def charge(left, right):
    return (abs(left).bit_length() + abs(right).bit_length() + 1) ** 2


def inverse_budget(value_bits, bits):
    core = (2 * bits + 1) * (6 * (2 * bits + 1) ** 2 + 12) + 1
    return (
        core
        + (value_bits + bits + 1) ** 2
        + 2 * (2 * bits + 1) ** 2
        + 3 * (bits + 1)
        + 20
    )


def inverse_model(value, modulus):
    old_r, r, old_s, s = value % modulus, modulus, 1, 0
    work, rounds = 0, 0
    while r:
        assert max(old_r, r, abs(old_s), abs(s)) <= modulus
        assert old_s * s <= 0 and abs(old_s) * r + abs(s) * old_r == modulus
        q = old_r // r
        assert max(q, q * r, abs(q * s)) <= modulus
        work += charge(old_r, r) + charge(q, r) + charge(old_r, q * r)
        work += charge(q, s) + charge(old_s, q * s) + r.bit_length() + 13
        old_r, r, old_s, s = r, old_r % r, s, old_s - q * s
        rounds += 1
    assert abs(old_s) <= modulus and rounds <= 2 * modulus.bit_length() + 1
    work += (
        1
        + charge(value, modulus)
        + 2 * charge(old_s, modulus)
        + 3 * (modulus.bit_length() + 1)
        + 20
    )
    assert work <= inverse_budget(value.bit_length(), modulus.bit_length())
    return old_s % modulus if old_r == 1 else None


def sqrt_model(value, shifted):
    bits = max(2, value.bit_length())
    estimate = 1 << ((value.bit_length() + 1) // 2) if shifted else value
    work, rounds = 0, 0
    if value >= 2:
        assert estimate.bit_length() <= bits and value < (estimate + 1) ** 2
        while True:
            q = value // estimate
            total = estimate + q
            nxt = total // 2
            assert (
                max(value.bit_length(), estimate.bit_length(), q.bit_length()) <= bits
            )
            assert max(total.bit_length(), nxt.bit_length()) <= bits + 1
            work += (
                charge(value, estimate)
                + charge(estimate, q)
                + charge(total, 2)
                + charge(nxt, estimate)
                + 12
            )
            rounds += 1
            if nxt >= estimate:
                break
            estimate = nxt
    assert rounds <= bits + 2
    assert work <= (bits + 2) * (4 * (2 * (bits + 1) + 1) ** 2 + 12)
    work += charge(value, 2) + 3
    bound = (bits + 3) ** 2 + 3 + (bits + 2) * (4 * (2 * (bits + 1) + 1) ** 2 + 12)
    if shifted and value >= 2:
        work += (
            value.bit_length()
            + charge(value.bit_length(), 1)
            + charge(value.bit_length() + 1, 2)
        )
        work += (1 << ((value.bit_length() + 1) // 2)).bit_length() + 9
        bound += 2 * bits + charge(bits, 1) + charge(bits + 1, 2) + 9
    assert work <= bound
    return value if value < 2 else estimate


def crt_model(trace, modulus, prime, residue):
    inv = inverse_model(modulus, prime)
    if inv is None:
        return None
    h, e = modulus.bit_length(), prime.bit_length()
    delta = residue - trace
    product = delta * inv
    q = product % prime
    scaled = modulus * q
    total = trace + scaled
    assert abs(delta).bit_length() <= h + e
    assert abs(product).bit_length() <= h + 2 * e
    assert q.bit_length() <= e and scaled.bit_length() <= h + e
    assert 0 <= total < modulus * prime and total.bit_length() <= h + e
    work = charge(residue, trace) + charge(delta, inv) + 2 * charge(product, prime)
    work += charge(modulus, q) + charge(trace, scaled) + 2 * charge(modulus, prime)
    work += 2 * charge(total, modulus * prime) + 8 * (h + e + 1) + 40
    assert work <= 10 * (2 * (h + 2 * e) + 1) ** 2 + 8 * (h + e + 1) + 40
    return total % (modulus * prime)


def finish_model(trace, modulus, bound, check):
    centered = trace - modulus if trace > bound else trace
    assert abs(centered) <= modulus
    bits = modulus.bit_length() + bound.bit_length() + check.bit_length() + 2
    work = charge(2, bound) + charge(2 * bound, modulus) + 4
    if 2 * bound < modulus:
        work += charge(bound, trace) + (charge(trace, modulus) if trace > bound else 0)
        work += charge(abs(centered), check) + abs(centered).bit_length() + 12
    assert work <= 5 * (2 * bits + 1) ** 2 + bits + 16
    return centered if 2 * bound < modulus and abs(centered) <= check else None


def python_crt():
    source = ast.parse((ROOT / "Python/Set8/schoof.py").read_text(encoding="utf8"))
    counter = next(
        node
        for node in source.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_count_points_with_residues"
    )
    updates = [
        node
        for node in ast.walk(counter)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "trace"
            for target in node.targets
        )
        and any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "inverse"
            for call in ast.walk(node)
        )
    ]
    assert len(updates) == 1
    modulus_updates = [
        node
        for node in ast.walk(counter)
        if isinstance(node, ast.AugAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "modulus"
    ]
    assert len(modulus_updates) == 1
    namespace = {"inverse": inverse}
    code = (
        "def update(trace, modulus, prime, residue):\n    "
        + ast.unparse(updates[0])
        + "\n    "
        + ast.unparse(modulus_updates[0])
        + "\n    return trace, modulus\n"
    )
    exec(compile(code, "<literal CRT update>", "exec"), namespace)
    return namespace["update"]


def method(source, signature):
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def write_harness(work):
    nt = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    roots = (ROOT / "CSharp/Set8/OrderCertificate.cs").read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    begin = source.index("            trace = NumberTheory.Mod(trace + modulus *")
    end = source.index("            modulus *= prime;", begin) + len(
        "            modulus *= prime;"
    )
    update = source[begin:end]
    native = (
        "using System.Numerics;\nusing System.Text.Json;\nstatic class NumberTheory {\n"
    )
    native += method(nt, "    public static BigInteger Mod(")
    native += (
        method(nt, "    public static BigInteger Inverse(")
        + "\n}\nstatic class OrderCertificates {\n"
    )
    for name in (
        "    internal static BigInteger IntegerSqrt(",
        "    internal static BigInteger IntegerSqrtManual(",
        "    private static BigInteger IntegerSqrtFrom(",
    ):
        native += method(roots, name) + "\n"
    native += "}\nstatic class Program {\nstatic BigInteger Update(BigInteger trace, BigInteger modulus, int prime, int residue) {\n"
    native += "BigInteger expectedModulus = modulus * prime;\n"
    native += (
        update
        + '\nif (modulus != expectedModulus) throw new InvalidOperationException("Wrong CRT modulus");\nreturn trace;\n}\n'
    )
    native += """
static void Main() {
  using var document = JsonDocument.Parse(Console.In.ReadToEnd());
  var replies = new List<string>();
  foreach (var row in document.RootElement.EnumerateArray()) {
    try {
      string op = row[0].GetString()!;
      BigInteger a = BigInteger.Parse(row[1].GetString()!);
      BigInteger answer = op switch {
        "inverse" => NumberTheory.Inverse(a, BigInteger.Parse(row[2].GetString()!)),
        "manualRoot" => OrderCertificates.IntegerSqrtManual(a),
        "shiftedRoot" => OrderCertificates.IntegerSqrt(a),
        "crt" => Update(a, BigInteger.Parse(row[2].GetString()!), int.Parse(row[3].GetString()!), int.Parse(row[4].GetString()!)),
        _ => throw new InvalidOperationException()
      };
      replies.Add(answer.ToString());
    } catch (ArgumentException) { replies.Add("none"); }
  }
  Console.Write(JsonSerializer.Serialize(replies));
}
}
"""
    (work / "Program.cs").write_text(native, encoding="utf8", newline="\n")
    (work / "Native.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation></PropertyGroup></Project>\n',
        encoding="utf8",
        newline="\n",
    )
    (work / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>\n",
        encoding="utf8",
        newline="\n",
    )


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    update = python_crt()
    requests, expected = [], []
    counts = {"inverse": 0, "nonunits": 0, "manualRoot": 0, "shiftedRoot": 0, "crt": 0}
    finishing_checks = 0

    def add(op, args, answer):
        requests.append([op, *map(str, args)])
        expected.append("none" if answer is None else str(answer))
        counts[op] += 1

    for bits in (0, 1, 2, 7, 16, 31, 64, 127, 256, 512, 1024):
        for modulus in (2, 3, 5, 7, 35, 97, 65537):
            for value in sorted({0, (1 << bits) - 1, (1 << bits) + 1}):
                answer = inverse_model(value, modulus)
                try:
                    actual = inverse(value, modulus)
                except ValueError:
                    actual = None
                reference = (
                    pow(value, -1, modulus) if math.gcd(value, modulus) == 1 else None
                )
                assert actual == answer == reference
                counts["nonunits"] += answer is None
                add("inverse", (value, modulus), answer)
    values = set(range(20))
    for bits in (
        *range(1, 20),
        31,
        32,
        63,
        64,
        127,
        128,
        255,
        256,
        511,
        512,
        1023,
        1024,
        2047,
        2048,
    ):
        for center in (1 << bits, ((1 << (bits // 2)) + 1) ** 2):
            values.update((center - 1, center, center + 1))
    for value in sorted(values):
        reference = math.isqrt(value)
        assert integer_sqrt_manual(value) == sqrt_model(value, False) == reference
        assert sqrt_model(value, True) == reference
        add("manualRoot", (value,), reference)
        add("shiftedRoot", (value,), reference)
    for actual in (-(10**30), -104729, -1, 0, 1, 104729, 10**30):
        trace, modulus = 0, 1
        for prime in (
            2,
            3,
            5,
            7,
            11,
            13,
            17,
            19,
            23,
            29,
            31,
            37,
            41,
            43,
            47,
            53,
            59,
            61,
            67,
        ):
            residue = actual % prime
            answer = crt_model(trace, modulus, prime, residue)
            assert update(trace, modulus, prime, residue) == (answer, modulus * prime)
            assert answer == actual % (modulus * prime)
            add("crt", (trace, modulus, prime, residue), answer)
            trace, modulus = answer, modulus * prime
        for bound in (abs(actual), modulus // 2, modulus):
            centered = trace - modulus if trace > bound else trace
            assert abs(centered) <= modulus
            for check in (
                0,
                abs(centered) - 1 if centered else 0,
                abs(centered),
                modulus,
            ):
                result = finish_model(trace, modulus, bound, check)
                finishing_checks += 1
                assert result is None or -bound <= result <= bound
    work = ROOT / "outputs/research/schoof-integer-work"
    work.mkdir(parents=True, exist_ok=True)
    write_harness(work)
    matrix = json.dumps(requests, separators=(",", ":"))
    (work / "cases.json").write_text(matrix, encoding="utf8")
    restored = subprocess.run(
        [
            "dotnet",
            "restore",
            str(work / "Native.csproj"),
            "--configfile",
            str(work / "NuGet.Config"),
            "--verbosity",
            "quiet",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if restored.returncode:
        raise RuntimeError((restored.stdout + restored.stderr)[-5000:])
    built = subprocess.run(
        [
            "dotnet",
            "build",
            str(work / "Native.csproj"),
            "--configuration",
            "Release",
            "--no-restore",
            "--nologo",
            "--verbosity",
            "quiet",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if built.returncode:
        raise RuntimeError((built.stdout + built.stderr)[-5000:])
    native = subprocess.run(
        ["dotnet", str(work / "bin/Release/net10.0/Native.dll")],
        input=matrix,
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    replies = json.loads(native.stdout)
    assert replies == expected
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES
    }
    result = dict(
        passed=True,
        pureMathematicsOnly=True,
        fullCounterCost=False,
        literalModulusUpdatesChecked=True,
        callsPerLanguage=len(requests),
        coverage=counts,
        finishingModelChecks=finishing_checks,
        maximumRootBits=max(values).bit_length(),
        matrixSha256=sha256(matrix.encode()).hexdigest(),
        sourceSha256=pins,
        nativeSourceSha256=sha256((work / "Program.cs").read_bytes()).hexdigest(),
        nativeRepliesSha256=sha256(native.stdout.encode()).hexdigest(),
    )
    path = ROOT / "docs/benchmarks/schoof-integer-work-checks.json"
    previous = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != result:
        result["recordedAtUtc"] = datetime.now(UTC).isoformat()
        temporary = path.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf8", newline="\n"
        )
        temporary.replace(path)
    print(
        f"PASS: {len(requests)} integer cases per host; {counts['nonunits']} nonunits; all computed work bounds hold"
    )


if __name__ == "__main__":
    entrypoint(main)
