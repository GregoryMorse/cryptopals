"""Compare real Python/C# oracle traces and verify their public arithmetic.

The attack always uses the RSA prefix-oracle class. The known fixture message
is used only by this independent verifier, after the attack has finished.
Rejected search spans are checked by small quotient-gap certificates rather
than replaying every private RSA operation in a proof kernel.
"""

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import asdict
from math import gcd
from pathlib import Path

from _common import ROOT, build_csharp_harness, entrypoint

sys.path.insert(0, str(ROOT))

from Python.entropy import FixtureEntropy
from Python.Set5.arithmetic import decode_integer_manual, invmod
from Python.Set6 import Solution6_47 as solution
from Python.Set6 import Solution6_48 as complete_solution
from Python.Set6.bleichenbacher import (
    BleichenbacherTrace,
    Pkcs1PrefixOracle,
    recover_plaintext,
)
from Python.Set6.rsa import ceil_div, fixture_key, fixture_key_manual, pkcs1_v1_5_pad

CSHARP = r"""
using System.Text.Json;
using Cryptopals;
using Cryptopals.Set5;
using Cryptopals.Set6;
bool manual = args.Contains("--manual");
bool complete = args.Contains("--challenge48");
int width = complete ? 768 : 256;
var key = manual
    ? RsaEncoding.FixtureKeyManual(width)
    : RsaEncoding.FixtureKey(width);
byte[] block = RsaEncoding.Pad(
    complete ? Solution6_48.Message : Solution6_47.Message,
    key.Width,
    new FixtureEntropy(complete
        ? "Challenge 48/certified/2"u8.ToArray()
        : "Challenge 47"u8.ToArray()));
var conforming = manual
    ? Arithmetic.DecodeIntegerManual(block)
    : Arithmetic.DecodeInteger(block);
var plaintext = complete
    ? conforming * Arithmetic.InvMod(3, key.Public.Modulus) % key.Public.Modulus
    : conforming;
var ciphertext = key.Public.EncryptInt(plaintext);
var oracle = new Pkcs1PrefixOracle(key, manual);
var trace = new BleichenbacherTrace();
var result = Bleichenbacher.RecoverPlaintext(
    key.Public, ciphertext, oracle.IsConforming,
    assumeConforming: !complete, manual: manual, trace: trace);
if (result.Queries != oracle.Queries)
    throw new InvalidOperationException("Oracle query mismatch.");
object Intervals(Interval[] intervals) => intervals.Select(interval => new[]
    { interval.Lower.ToString(), interval.Upper.ToString() }).ToArray();
Console.WriteLine(JsonSerializer.Serialize(new
{
    version = 1,
    challenge = complete ? 48 : 47,
    modulus = key.Public.Modulus.ToString(),
    ciphertext = ciphertext.ToString(),
    plaintext = result.Plaintext.ToString(),
    width = key.Width,
    queries = result.Queries,
    rounds = result.Rounds,
    maximum_intervals = result.MaximumIntervals,
    initial_queries = trace.InitialQueries,
    blinding_factor = result.BlindingFactor.ToString(),
    bands = trace.Bands.Select(band => new
    {
        phase = band.Phase,
        first = band.First.ToString(),
        last = band.Last.ToString(),
        accepted = band.Accepted?.ToString(),
        quotient = band.Quotient?.ToString()
    }),
    steps = trace.Rounds.Select(step => new
    {
        multiplier = step.Multiplier.ToString(),
        before = Intervals(step.Before),
        after = Intervals(step.After),
        queries = step.Queries
    })
}));
"""


def python_transcript(manual: bool = False, challenge: int = 47) -> dict:
    width = 768 if challenge == 48 else 256
    key = (fixture_key_manual if manual else fixture_key)(width)
    block = pkcs1_v1_5_pad(
        complete_solution.MESSAGE if challenge == 48 else solution.MESSAGE,
        key.width,
        FixtureEntropy(
            b"Challenge 48/certified/2" if challenge == 48 else b"Challenge 47"
        ),
    )
    conforming = (
        decode_integer_manual(block) if manual else int.from_bytes(block, "big")
    )
    plaintext = (
        conforming * invmod(3, key.public.modulus) % key.public.modulus
        if challenge == 48
        else conforming
    )
    ciphertext = key.public.encrypt_int(plaintext)
    oracle = Pkcs1PrefixOracle(key, manual=manual)
    trace = BleichenbacherTrace()
    result = recover_plaintext(
        key.public,
        ciphertext,
        oracle.is_conforming,
        assume_conforming=challenge == 47,
        manual=manual,
        trace=trace,
    )
    if result.queries != oracle.queries:
        raise AssertionError("Oracle query mismatch")
    bands = []
    for item in trace.bands:
        band = asdict(item)
        for name in ("first", "last", "accepted", "quotient"):
            band[name] = None if band[name] is None else str(band[name])
        bands.append(band)
    return {
        "version": 1,
        "challenge": challenge,
        "modulus": str(key.public.modulus),
        "ciphertext": str(ciphertext),
        "plaintext": str(result.plaintext),
        "width": key.width,
        "queries": result.queries,
        "rounds": result.rounds,
        "maximum_intervals": result.maximum_intervals,
        "initial_queries": trace.initial_queries,
        "blinding_factor": str(trace.blinding_factor),
        "bands": bands,
        "steps": [
            {
                "multiplier": str(step.multiplier),
                "before": [[str(lower), str(upper)] for lower, upper in step.before],
                "after": [[str(lower), str(upper)] for lower, upper in step.after],
                "queries": step.queries,
            }
            for step in trace.rounds
        ],
    }


def rejected_gap_checks(
    message: int, modulus: int, b: int, first: int, last: int
) -> int:
    """Certify every rejected multiplier by exhausting only possible quotients."""
    if first > last:
        return 0
    checks = 0
    for quotient in range(message * first // modulus, message * last // modulus + 1):
        lower = max(first, ceil_div(2 * b + quotient * modulus, message))
        upper = min(last, (3 * b - 1 + quotient * modulus) // message)
        if lower <= upper:
            raise AssertionError(f"False rejection at multiplier {lower}")
        checks += 1
    return checks


def independent_refinement(intervals: list[tuple[int, int]], s: int, n: int, b: int):
    proposals = []
    for a, z in intervals:
        for r in range(
            max(0, ceil_div(a * s - 3 * b + 1, n)), (z * s - 2 * b) // n + 1
        ):
            lo, hi = (
                max(a, ceil_div(2 * b + r * n, s)),
                min(z, (3 * b - 1 + r * n) // s),
            )
            if lo <= hi:
                proposals.append((lo, hi))
    # Union by a sweep of all endpoints; this does not call either host merge.
    events = {}
    for lo, hi in proposals:
        events[lo] = events.get(lo, 0) + 1
        events[hi + 1] = events.get(hi + 1, 0) - 1
    merged, active, start = [], 0, None
    for endpoint in sorted(events):
        before = active
        active += events[endpoint]
        if before == 0 and active:
            start = endpoint
        if before and active == 0:
            merged.append((start, endpoint - 1))
    return merged


def verify_transcript(receipt: dict) -> dict:
    n, m = int(receipt["modulus"]), int(receipt["plaintext"])
    b = 1 << (8 * (receipt["width"] - 2))
    challenge = receipt["challenge"]
    if challenge not in (47, 48):
        raise AssertionError("Unknown padding-oracle challenge")
    fixture = fixture_key(768 if challenge == 48 else 256)
    expected_block = pkcs1_v1_5_pad(
        complete_solution.MESSAGE if challenge == 48 else solution.MESSAGE,
        fixture.width,
        FixtureEntropy(
            b"Challenge 48/certified/2" if challenge == 48 else b"Challenge 47"
        ),
    )
    conforming = int.from_bytes(expected_block, "big")
    expected_message = conforming * invmod(3, n) % n if challenge == 48 else conforming
    factor = 3 if challenge == 48 else 1
    working = m * factor % n
    if not (
        receipt["version"] == 1
        and receipt["width"] == fixture.width
        and n == fixture.public.modulus
        and m == expected_message
        and int(receipt["ciphertext"]) == pow(m, 3, n)
        and 0 < m < n
        and working == conforming
        and 2 * b <= working < 3 * b
        and receipt["initial_queries"] == (2 if challenge == 48 else 1)
        and receipt["blinding_factor"] == str(factor)
    ):
        raise AssertionError("Wrong padding-oracle starting state")
    if challenge == 48 and (
        gcd(2, n) != 1
        or gcd(3, n) != 1
        or 2 * b <= m % n < 3 * b
        or 2 * b <= m * 2 % n < 3 * b
    ):
        raise AssertionError("Wrong blinding search")
    blinded_ciphertext = int(receipt["ciphertext"]) * pow(factor, 3, n) % n
    if blinded_ciphertext != pow(working, 3, n):
        raise AssertionError(
            "Blinded public ciphertext does not match the retained plaintext"
        )
    bands, cursor, queries, gap_checks = (
        receipt["bands"],
        0,
        receipt["initial_queries"],
        0,
    )
    intervals, previous, maximum = [(2 * b, 3 * b - 1)], None, 1
    public_power_checks = 0
    for step_index, step in enumerate(receipt["steps"]):
        if [(int(a), int(z)) for a, z in step["before"]] != intervals:
            raise AssertionError("Broken interval-state chain")
        phase = (
            "first"
            if previous is None
            else "multiple"
            if len(intervals) > 1
            else "single"
        )
        quotient = (
            None
            if phase != "single"
            else ceil_div(2 * (intervals[0][1] * previous - 2 * b), n)
        )
        while True:
            if cursor >= len(bands):
                raise AssertionError("Missing search band")
            band = bands[cursor]
            cursor += 1
            first, last = int(band["first"]), int(band["last"])
            accepted = None if band["accepted"] is None else int(band["accepted"])
            if (
                band["phase"] != phase
                or (None if band["quotient"] is None else int(band["quotient"]))
                != quotient
            ):
                raise AssertionError("Wrong search branch or quotient")
            if phase == "single":
                a, z = intervals[0]
                expected = (
                    ceil_div(2 * b + quotient * n, z),
                    (3 * b - 1 + quotient * n) // a,
                )
                if (first, last) != expected:
                    raise AssertionError("Wrong single-interval search bounds")
            elif (
                first != (ceil_div(n, 3 * b) if phase == "first" else previous + 1)
                or accepted != last
            ):
                raise AssertionError("Wrong linear search start/stop")
            rejected_end = last if accepted is None else accepted - 1
            if accepted is not None and not first <= accepted <= last:
                raise AssertionError("Accepted multiplier outside its band")
            gap_checks += rejected_gap_checks(working, n, b, first, rejected_end)
            queries += max(0, rejected_end - first + 1)
            if accepted is not None:
                if not 2 * b <= working * accepted % n < 3 * b:
                    raise AssertionError("False acceptance")
                queries += 1
                break
            if phase != "single":
                raise AssertionError("Linear search did not find its claimed hit")
            quotient += 1
        if int(step["multiplier"]) != accepted or step["queries"] != queries:
            raise AssertionError("Search result or query accounting mismatch")
        intervals = independent_refinement(intervals, accepted, n, b)
        if [(int(a), int(z)) for a, z in step["after"]] != intervals:
            raise AssertionError("Wrong refinement or union")
        if not any(a <= working <= z for a, z in intervals):
            raise AssertionError("True plaintext discarded")
        maximum = max(maximum, len(intervals))
        represented = sum(z - a + 1 for a, z in intervals)
        if represented <= 3:
            if step_index + 1 != len(receipt["steps"]):
                raise AssertionError(
                    "Search continued after the public stopping condition"
                )
            matched = None
            for a, z in intervals:
                for candidate in range(a, z + 1):
                    public_power_checks += 1
                    if pow(candidate, 3, n) == blinded_ciphertext:
                        matched = candidate
                        break
                if matched is not None:
                    break
            if matched != working:
                raise AssertionError(
                    "Public readout did not select the retained plaintext"
                )
        previous = accepted
    if cursor != len(bands) or not 1 <= sum(z - a + 1 for a, z in intervals) <= 3:
        raise AssertionError("Unused bands or absent public terminal state")
    if public_power_checks == 0 or public_power_checks > 3:
        raise AssertionError("Public readout used an invalid number of exponentiations")
    if working * invmod(factor, n) % n != m:
        raise AssertionError("Wrong final unblinding")
    if pow(m, 3, n) != int(receipt["ciphertext"]):
        raise AssertionError(
            "Unblinded plaintext does not re-encrypt to the original ciphertext"
        )
    if not (
        queries == receipt["queries"] <= 2_000_000
        and len(receipt["steps"]) == receipt["rounds"]
        and maximum == receipt["maximum_intervals"]
    ):
        raise AssertionError("Wrong final counters or exhausted budget")
    return {
        "queries": queries,
        "rounds": len(receipt["steps"]),
        "bands": cursor,
        "quotient_gap_checks": gap_checks,
        "maximum_intervals": maximum,
        "terminal_candidates": sum(z - a + 1 for a, z in intervals),
        "public_power_checks": public_power_checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-only", action="store_true")
    parser.add_argument(
        "--reuse-receipt",
        action="store_true",
        help="Verify a saved Python receipt and compare C# without rerunning Python",
    )
    parser.add_argument("--challenge", type=int, choices=(47, 48), default=47)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="verify the complete transcript without retaining its large JSON copy",
    )
    args = parser.parse_args()
    if args.summary_only and args.reuse_receipt:
        parser.error("--summary-only cannot be combined with --reuse-receipt")
    if args.output is None:
        args.output = ROOT / f"outputs/research/padding{args.challenge}-transcript.json"
    if args.reuse_receipt:
        reference = json.loads(args.output.read_text(encoding="utf-8"))
        if reference["challenge"] != args.challenge:
            raise AssertionError("Receipt belongs to a different challenge")
    else:
        reference = python_transcript(challenge=args.challenge)
        if python_transcript(manual=True, challenge=args.challenge) != reference:
            raise AssertionError("Python manual/reference traces differ")
    if not args.python_only:
        executable, environment = build_csharp_harness(
            f"padding{args.challenge}-transcript", CSHARP
        )
        data_directory = executable.parent / "data"
        data_directory.mkdir(exist_ok=True)
        shutil.copyfile(
            ROOT / "data/rsa-set6-fixtures.json",
            data_directory / "rsa-set6-fixtures.json",
        )
        shutil.copyfile(
            ROOT / "data/pratt-padding48.json", data_directory / "pratt-padding48.json"
        )
        for options in ([], ["--manual"]):
            if args.challenge == 48:
                options = [*options, "--challenge48"]
            result = subprocess.run(
                ["dotnet", str(executable), *options],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
            )
            if result.returncode:
                detail = f"{result.stdout}{result.stderr}"
                raise RuntimeError(
                    f"C# transcript failed ({result.returncode}):\n{detail}"
                )
            if json.loads(result.stdout) != reference:
                raise AssertionError(f"C# trace differs: {options}")
    summary = verify_transcript(reference)
    if not args.summary_only:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    entrypoint(main)
