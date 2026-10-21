"""Reproduce the fixed noisy-timing attack's full query and median transcript.

Run without arguments to check the pinned certificate. Pass --write only when
intentionally refreshing it after a reviewed source change.
"""

import argparse
import hashlib
import json
import subprocess
import sys

from _common import ROOT, build_csharp_harness

sys.path.insert(0, str(ROOT))
from Python.entropy import FixtureEntropy  # noqa: E402
from Python.Set4.Solution4_31 import KEY  # noqa: E402
from Python.Set4.timing import (  # noqa: E402
    FixtureNoise,
    HmacTimingService,
    VirtualTimingTransport,
    recover_signature,
    recover_signature_noisy_manual,
)
from Python.Set5.sha256_manual import digest as sha256_manual  # noqa: E402

CERTIFICATE = ROOT / "docs/certificates/timing32_seeded.json"
LEAN_CERTIFICATE = ROOT / "lean/Timing32SeededMedians.lean"
LEAN_AUDIT = ROOT / "lean/AuditTiming32SeededMedians.lean"
EXPECTED_TAG = "c3ee4d7eac8da094501071497c739e1be0ea192e"

CSHARP_PROGRAM = r"""
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cryptopals;
using Cryptopals.Set4;
using Cryptopals.Set5;

object Run(bool manual)
{
    var service = new HmacTimingService(Solution4_31.Key, 5000);
    Func<byte[], byte[]>? digest = manual
        ? new Func<byte[], byte[]>(Sha256Manual.Digest) : null;
    var noiseEntropy = new FixtureEntropy("Timing noise"u8.ToArray(), digest: digest);
    var attackerEntropy = new FixtureEntropy(
        "Timing attacker"u8.ToArray(), digest: digest);
    var transport = new VirtualTimingTransport(service,
        noise: new FixtureNoise("Timing noise"u8.ToArray(), entropy: noiseEntropy).Next,
        manual: manual);
    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    var rows = new List<object>();
    int acceptedAttempt = -1, acceptedPosition = -1;
    long acceptedQuery = -1;

    TimingMeasurement Measure(byte[] signature)
    {
        TimingMeasurement result = transport.Measure(signature);
        byte[] frame = new byte[29];
        signature.CopyTo(frame, 0);
        frame[20] = result.Accepted ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteInt64LittleEndian(frame.AsSpan(21), result.ElapsedUs);
        hash.AppendData(frame);
        return result;
    }

    void OnScores(int attempt, int position, long[] medians) =>
        rows.Add(new { attempt, position, medians });
    void OnAccept(int attempt, int position, byte[] signature)
    {
        acceptedAttempt = attempt;
        acceptedPosition = position;
        acceptedQuery = transport.Queries;
    }

    byte[] tag = manual
        ? TimingAttack.RecoverSignatureNoisyManual(Measure,
            entropy: attackerEntropy, onScores: OnScores, onAccept: OnAccept)
        : TimingAttack.RecoverSignature(Measure,
            samples: 65, paired: true, attempts: 2, entropy: attackerEntropy,
            onScores: OnScores, onAccept: OnAccept);
    return new {
        rows,
        acceptedAttempt,
        acceptedPosition,
        acceptedQuery,
        queries = transport.Queries,
        noiseBlocks = noiseEntropy.GeneratedBlocks,
        noiseBuffered = noiseEntropy.BufferedBytes,
        attackerBlocks = attackerEntropy.GeneratedBlocks,
        attackerBuffered = attackerEntropy.BufferedBytes,
        resultTag = Convert.ToHexString(tag).ToLowerInvariant(),
        transcriptSha256 = Convert.ToHexString(
            hash.GetHashAndReset()).ToLowerInvariant()
    };
}

object FixtureBlocks()
{
    var blocks = new List<object>();
    foreach (string seed in new[] { "Timing noise", "Timing attacker" })
        foreach (int counter in new[] {
            0, 1, 255, 1023, 39397, 46458, 130514, 158093, 200000 })
        {
            byte[] encodedCounter = new byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(encodedCounter, (ulong)counter);
            byte[] input = [.. "Cryptopals fixture\0"u8.ToArray(),
                .. Encoding.ASCII.GetBytes(seed), .. encodedCounter];
            byte[] manual = Sha256Manual.Digest(input);
            if (!manual.SequenceEqual(SHA256.HashData(input)))
                throw new InvalidOperationException("Manual SHA-256 fixture mismatch");
            blocks.Add(new {
                seed, counter,
                blockHex = Convert.ToHexString(manual).ToLowerInvariant()
            });
        }
    return blocks;
}

Console.WriteLine(JsonSerializer.Serialize(new {
    reference = Run(false), manual = Run(true), fixtureBlocks = FixtureBlocks()
}));
"""


def python_route(*, manual: bool) -> dict:
    service = HmacTimingService(key=KEY, delay_us=5000)
    digest_function = sha256_manual if manual else None
    noise_entropy = FixtureEntropy(b"Timing noise", digest=digest_function)
    attacker_entropy = FixtureEntropy(b"Timing attacker", digest=digest_function)
    transport = VirtualTimingTransport(
        service,
        noise=FixtureNoise(b"Timing noise", entropy=noise_entropy),
        manual=manual,
    )
    digest = hashlib.sha256()
    rows: list[dict] = []
    accepted = {"acceptedAttempt": -1, "acceptedPosition": -1, "acceptedQuery": -1}

    def measure(signature: bytes):
        result = transport(signature)
        digest.update(signature)
        digest.update(bytes([int(result.accepted)]))
        digest.update(result.elapsed_us.to_bytes(8, "little", signed=True))
        return result

    def on_scores(attempt: int, position: int, medians: tuple[int, ...]) -> None:
        rows.append(
            {"attempt": attempt, "position": position, "medians": list(medians)}
        )

    def on_accept(attempt: int, position: int, signature: bytes) -> None:
        accepted.update(
            acceptedAttempt=attempt,
            acceptedPosition=position,
            acceptedQuery=transport.queries,
        )

    if manual:
        tag = recover_signature_noisy_manual(
            measure,
            entropy=attacker_entropy,
            on_scores=on_scores,
            on_accept=on_accept,
        )
    else:
        tag = recover_signature(
            measure,
            samples=65,
            paired=True,
            attempts=2,
            entropy=attacker_entropy,
            on_scores=on_scores,
            on_accept=on_accept,
        )
    return {
        "rows": rows,
        **accepted,
        "queries": transport.queries,
        "noiseBlocks": noise_entropy.generated_blocks,
        "noiseBuffered": noise_entropy.buffered_bytes,
        "attackerBlocks": attacker_entropy.generated_blocks,
        "attackerBuffered": attacker_entropy.buffered_bytes,
        "resultTag": tag.hex(),
        "transcriptSha256": digest.hexdigest(),
    }


def csharp_routes() -> dict:
    assembly, environment = build_csharp_harness("timing32-trace", CSHARP_PROGRAM)
    result = subprocess.run(
        ["dotnet", str(assembly)],
        cwd=ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def python_fixture_blocks() -> list[dict]:
    blocks = []
    for seed in ("Timing noise", "Timing attacker"):
        for counter in (0, 1, 255, 1023, 39_397, 46_458, 130_514, 158_093, 200_000):
            source = (
                b"Cryptopals fixture\0"
                + seed.encode("ascii")
                + counter.to_bytes(8, "big")
            )
            manual = sha256_manual(source)
            if manual != hashlib.sha256(source).digest():
                raise AssertionError("Manual SHA-256 fixture mismatch")
            blocks.append({"seed": seed, "counter": counter, "blockHex": manual.hex()})
    return blocks


def sampler_receipt(seed: bytes, schedule) -> dict:
    """Independently replay every four-byte rejection decision in a fixture."""
    actual = FixtureEntropy(seed)
    raw = FixtureEntropy(seed)
    rejected = []
    calls = 0
    for calls, bound in enumerate(schedule, start=1):
        limit = 2**32 - 2**32 % bound
        for _ in range(256):
            offset = 32 * raw.generated_blocks - raw.buffered_bytes
            word = int.from_bytes(raw.bytes(4), "big")
            if word < limit:
                expected = word % bound
                break
            rejected.append(
                {"call": calls, "bound": bound, "offset": offset, "word": word}
            )
        else:
            raise AssertionError("Fixture sampler exhausted its 256-attempt budget")
        if actual.below(bound) != expected:
            raise AssertionError("Fixture sampler differs from direct rejection replay")
    if (actual.generated_blocks, actual.buffered_bytes) != (
        raw.generated_blocks,
        raw.buffered_bytes,
    ):
        raise AssertionError(
            "Fixture sampler and direct replay consumed different bytes"
        )
    return {
        "calls": calls,
        "rejected": rejected,
        "blocks": actual.generated_blocks,
        "buffered": actual.buffered_bytes,
    }


def checked_trace() -> dict:
    python = {
        "reference": python_route(manual=False),
        "manual": python_route(manual=True),
        "fixtureBlocks": python_fixture_blocks(),
    }
    csharp = csharp_routes()
    if python != csharp:
        raise AssertionError("Python/C# timing query or median transcript differs")
    if python["reference"] != python["manual"]:
        raise AssertionError("Reference/manual timing transcript differs")
    trace = python["reference"]
    expected = bytes.fromhex(EXPECTED_TAG)
    if trace["resultTag"] != EXPECTED_TAG or trace["queries"] > 2_662_402:
        raise AssertionError("Wrong recovered tag or exhausted query budget")
    if trace["acceptedQuery"] != trace["queries"]:
        raise AssertionError("Acceptance was not the final recorded query")
    for prefix in ("noise", "attacker"):
        if trace[f"{prefix}Blocks"] < 1 or not 0 <= trace[f"{prefix}Buffered"] < 32:
            raise AssertionError("Invalid fixture counter-stream endpoint")
    if len(trace["rows"]) != trace["acceptedPosition"]:
        raise AssertionError("Median rows do not end at the accepted position")
    shuffles = len(trace["rows"]) * 65 + 1
    sampler = {
        "noise": sampler_receipt(
            b"Timing noise",
            (bound for _ in range(trace["queries"]) for bound in (8001, 19)),
        ),
        "attacker": sampler_receipt(
            b"Timing attacker",
            (bound for _ in range(shuffles) for bound in range(256, 1, -1)),
        ),
    }
    for name in ("noise", "attacker"):
        if (sampler[name]["blocks"], sampler[name]["buffered"]) != (
            trace[f"{name}Blocks"],
            trace[f"{name}Buffered"],
        ):
            raise AssertionError("Sampler replay differs from recorded stream endpoint")
    for position, row in enumerate(trace["rows"]):
        scores = row["medians"]
        if row["attempt"] != 0 or row["position"] != position or len(scores) != 256:
            raise AssertionError("Unexpected retry, position or candidate count")
        correct = expected[position]
        runner_up = max(score for byte, score in enumerate(scores) if byte != correct)
        if scores[correct] <= runner_up:
            raise AssertionError(f"No strict median winner at position {position}")
    return {
        "key": KEY.decode("ascii"),
        "file": "foo",
        "noiseSeed": "Timing noise",
        "attackerSeed": "Timing attacker",
        "delayUs": 5000,
        "samples": 65,
        "attempts": 2,
        "expectedTag": EXPECTED_TAG,
        "fixtureBlocks": python["fixtureBlocks"],
        "sampler": sampler,
        **trace,
    }


def render_lean(certificate: dict) -> str:
    rows = certificate["rows"]
    lines = [
        "import Solution4_32",
        "",
        "/-! The pinned Challenge 32 virtual-clock median certificate.",
        "The cross-language source transcript is checked by",
        "`python scripts/check_timing32_trace.py`; the kernel checks these",
        "recorded score inequalities. This does not prove the SHA-256 fixture",
        "generator produced the recorded transcript. -/",
        "namespace Cryptopals.NoisyTiming",
        "open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.HMACTiming",
        "",
        "set_option maxHeartbeats 0",
        "set_option maxRecDepth 100000",
        "",
        "private def seededMedians : Array (Array Int) := #[",
    ]
    for row in rows:
        scores = row["medians"]
        lines.append("  #[")
        for index in range(0, 256, 16):
            chunk = ", ".join(str(score) for score in scores[index : index + 16])
            lines.append(f"    {chunk}" + ("," if index + 16 < 256 else ""))
        lines.append("  ]" + ("," if row is not rows[-1] else ""))
    lines.extend(
        [
            "]",
            "",
            "private def strictWinner (position expected : Nat) : Bool :=",
            "  (List.range 256).all fun candidate =>",
            "    candidate == expected ||",
            "      decide ((seededMedians[position]!)[candidate]! <",
            "        (seededMedians[position]!)[expected]!)",
            "",
            "private def selectedByte (position : Nat) : Byte :=",
            "  best (fun candidate : Byte =>",
            "    (seededMedians[position]!)[candidate.toNat]!) 0 keys",
            "",
            "theorem seeded_rows_complete : seededMedians.size = 19 ∧",
            "    seededMedians.toList.all (fun row => row.size == 256) = true := by",
            "  decide +kernel",
            "",
        ]
    )
    for row in rows:
        position = row["position"]
        correct = bytes.fromhex(EXPECTED_TAG)[position]
        lines.extend(
            [
                f"theorem seeded_unique_{position} :",
                f"    strictWinner {position} {correct} = true := by decide +kernel",
                "",
                f"theorem seeded_best_{position} :",
                f"    selectedByte {position} = {correct} := by decide +kernel",
                "",
            ]
        )
    selected = ", ".join(f"selectedByte {row['position']}" for row in rows)
    rewrites = ", ".join(f"seeded_best_{row['position']}" for row in rows)
    lines.extend(
        [
            "theorem seeded_selected_prefix :",
            f"    [{selected}] =",
            '      (stateBytes (hmac (ascii "Timing lab secret") '
            '(ascii "foo"))).take 19 := by',
            "  rw [timing_lab_tag]",
            f"  simp only [{rewrites}]",
            "  decide",
            "",
            "end Cryptopals.NoisyTiming",
            "",
        ]
    )
    return "\n".join(lines)


def render_lean_audit(certificate: dict) -> str:
    lines = [
        "import Timing32SeededMedians",
        "",
        "#print axioms Cryptopals.NoisyTiming.seeded_rows_complete",
    ]
    for row in certificate["rows"]:
        lines.append(
            f"#print axioms Cryptopals.NoisyTiming.seeded_unique_{row['position']}"
        )
        lines.append(
            f"#print axioms Cryptopals.NoisyTiming.seeded_best_{row['position']}"
        )
    lines.append("#print axioms Cryptopals.NoisyTiming.seeded_selected_prefix")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="refresh pinned certificate"
    )
    options = parser.parse_args()
    actual = checked_trace()
    if options.write:
        CERTIFICATE.parent.mkdir(parents=True, exist_ok=True)
        CERTIFICATE.write_text(
            json.dumps(actual, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        LEAN_CERTIFICATE.write_text(render_lean(actual), encoding="utf-8")
        LEAN_AUDIT.write_text(render_lean_audit(actual), encoding="utf-8")
    elif json.loads(CERTIFICATE.read_text(encoding="utf-8")) != actual:
        raise AssertionError("Pinned timing certificate differs from current sources")
    elif LEAN_CERTIFICATE.read_text(encoding="utf-8") != render_lean(actual):
        raise AssertionError("Lean median certificate differs from current sources")
    elif LEAN_AUDIT.read_text(encoding="utf-8") != render_lean_audit(actual):
        raise AssertionError("Lean median audit differs from current sources")
    print(
        f"Timing 32: {len(actual['rows'])} strict median rows, "
        f"accepted at query {actual['queries']}, "
        f"four Python/C# reference/manual transcripts agree"
    )


if __name__ == "__main__":
    main()
