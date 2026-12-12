"""Check the paired Euclidean quotient selector against direct finite scans."""

import json
import random
import subprocess
import sys

from _common import ROOT, build_csharp_harness, entrypoint

sys.path.insert(0, str(ROOT))

from Python.Set6.bleichenbacher import _first_nonempty_quotient, _floor_sum_euclid

CSHARP = r"""
using System.Numerics;
using System.Text.Json;
using Cryptopals.Set6;

using var document = JsonDocument.Parse(Console.In.ReadToEnd());
var source = document.RootElement;
BigInteger Number(JsonElement item) => BigInteger.Parse(item.GetString()!);
var sums = source.GetProperty("sums").EnumerateArray().Select(row =>
{
    BigInteger[] values = row.EnumerateArray().Select(Number).ToArray();
    return Bleichenbacher.FloorSumEuclid(
        values[0], values[1], values[2], values[3]).ToString();
}).ToArray();
var windows = source.GetProperty("windows").EnumerateArray().Select(row =>
{
    BigInteger[] values = row.EnumerateArray().Select(Number).ToArray();
    return Bleichenbacher.FirstNonemptyQuotient(values[0], values[1], values[2],
        values[3], values[4]).ToString();
}).ToArray();
Console.Write(JsonSerializer.Serialize(new { sums, windows }));
"""


def direct_floor_sum(count: int, modulus: int, slope: int, offset: int) -> int:
    return sum((slope * index + offset) // modulus for index in range(count))


def direct_first_quotient(
    lower: int, upper: int, modulus: int, b: int, first: int
) -> int:
    return next(
        quotient
        for quotient in range(first, first + 3 * b)
        if (2 * b + quotient * modulus + upper - 1) // upper
        <= (3 * b - 1 + quotient * modulus) // lower
    )


def main() -> None:
    random_source = random.Random(4748)
    sum_cases = [
        (
            random_source.randrange(0, 1000),
            random_source.randrange(1, 1000),
            random_source.randrange(0, 10000),
            random_source.randrange(0, 10000),
        )
        for _ in range(1000)
    ]
    window_cases = []
    for _ in range(3000):
        b = random_source.randrange(2, 257)
        modulus = random_source.randrange(3 * b, 64 * b)
        lower = random_source.randrange(2 * b, 3 * b)
        upper = random_source.randrange(lower, 3 * b)
        first = random_source.randrange(0, 20)
        window_cases.append((lower, upper, modulus, b, first))
    for index in range(5):
        b = 256 ** (index + 2)
        lower, upper = 3 * b - 4, 3 * b - 1
        modulus = 255 * lower - 1
        window_cases.append((lower, upper, modulus, b, 4))

    expected_sums = [direct_floor_sum(*case) for case in sum_cases]
    expected_windows = [direct_first_quotient(*case) for case in window_cases[:3000]]
    for case, expected in zip(sum_cases, expected_sums, strict=True):
        if _floor_sum_euclid(*case) != expected:
            raise AssertionError(f"Python floor sum differs: {case}")
    for case, expected in zip(window_cases[:3000], expected_windows, strict=True):
        if _first_nonempty_quotient(*case) != expected:
            raise AssertionError(f"Python quotient differs: {case}")
    large_results = []
    for index, case in enumerate(window_cases[3000:]):
        result = _first_nonempty_quotient(*case)
        if result - case[4] + 1 < 128 * 256**index - 2:
            raise AssertionError(f"The exact byte-width gap disappeared: {index}")
        large_results.append(result)
    expected_windows.extend(large_results)

    executable, environment = build_csharp_harness("padding-fast-quotient", CSHARP)
    request = {
        "sums": [[str(value) for value in case] for case in sum_cases],
        "windows": [[str(value) for value in case] for case in window_cases],
    }
    result = subprocess.run(
        ["dotnet", str(executable)],
        input=json.dumps(request),
        text=True,
        capture_output=True,
        cwd=ROOT,
        env=environment,
    )
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    observed = json.loads(result.stdout)
    if observed["sums"] != [str(value) for value in expected_sums]:
        raise AssertionError("C# floor sums differ")
    if observed["windows"] != [str(value) for value in expected_windows]:
        raise AssertionError("C# first quotients differ")
    print(
        json.dumps(
            {
                "passed": True,
                "floorSumCases": len(sum_cases),
                "directQuotientCases": 3000,
                "bytePowerGapCases": 5,
                "largestSkippedWindowPrefix": large_results[-1] - 4,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    entrypoint(main)
