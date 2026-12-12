"""Replay both default field screens against one byte stream, including exhaustion."""

import hashlib
import itertools
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from _common import ROOT, build_csharp_harness, entrypoint

# Only the two predicates are called here. Even when the first reports
# exhaustion, the harness runs the second at the next unread word.
HARNESS = r"""
using System.Numerics;
using System.Text.Json;
using Cryptopals;
using Cryptopals.Set5;

var records = new List<object>();
foreach (var entry in JsonSerializer.Deserialize<Case[]>(File.ReadAllText(args[0]))!)
{
    var data = File.ReadAllBytes(
        Path.Combine(Path.GetDirectoryName(args[0])!, entry.File));
    foreach (bool manual in new[] {false, true})
    {
        var stream = new Tape(data, entry.Width);
        foreach (bool route in new[] {manual, true})
        {
            string result;
            try
            {
                result = Arithmetic.IsProbablePrime(
                    BigInteger.Parse(entry.P), entropy: stream,
                    manual: route) ? "accept" : "reject";
            }
            catch (InvalidOperationException ex)
                when (ex.Message.Contains("reliability budget"))
            {
                result = "exhausted";
            }
            records.Add(new { name = entry.File, manual, result,
                offset = stream.Offset });
        }
        if (stream.Offset != data.Length)
            throw new InvalidOperationException("Unread words");
    }
}
Console.WriteLine(JsonSerializer.Serialize(records));

sealed record Case(string P, string File, int Width);

sealed class Tape(byte[] data, int width) : IEntropy
{
    public int Offset { get; private set; }

    public byte[] Bytes(int count)
    {
        if (count != width)
            throw new InvalidOperationException("Unexpected word width");
        var word = data.AsSpan(Offset, count).ToArray();
        Offset += count;
        return word;
    }

    public int Below(int bound) =>
        throw new InvalidOperationException("Unexpected sampler");
}
"""


def cases():
    # The literal schedules are independent of the host constants. Each
    # number counts unsuccessful words before one success, or all 256 on
    # exhaustion. The omitted suffix of a failed call is never consumed.
    yield (1 << 64) - 59, "fixed", [], []
    clean = [0] * 80
    mixed = [i % 5 for i in range(80)]
    for bits in (89, 127):
        p = (1 << bits) - 1
        yield p, "immediate", clean, clean
        yield p, "offset", mixed, list(reversed(mixed))
        yield p, "last-both", [255] * 80, [255] * 80
        yield p, "abort-left", [256], clean
        yield p, "abort-right", clean, [256]
        yield p, "abort-last-left", [255] * 79 + [256], mixed
        yield p, "abort-last-right", mixed, [255] * 79 + [256]
        yield p, "abort-both", mixed[:-1] + [256], [256]


def tape(p, schedules):
    bound = p - 3
    width = (bound.bit_length() + 7) // 8
    # Both boundary words have all discarded high bits set. After
    # masking, bound must be refused and bound - 1 must be accepted.
    high = (1 << (8 * width)) - (1 << bound.bit_length())
    rejected, accepted = [(high + x).to_bytes(width, "big") for x in (bound, bound - 1)]
    data = bytearray()
    expected = []
    for schedule in schedules:
        for index, count in enumerate(schedule):
            if not (0 <= count <= 256) or count == 256 and index + 1 != len(schedule):
                raise ValueError("Invalid schedule")
            data.extend(rejected * count)
            if count != 256:
                data.extend(accepted)
        failed = bool(schedule and schedule[-1] == 256)
        if not failed and len(schedule) != (80 if p >= 2**64 else 0):
            raise ValueError("Successful schedule has the wrong number of rounds")
        expected.append(("exhausted" if failed else "accept", len(data)))
    return width, data, expected


class Tape:
    def __init__(self, data, width):
        self.data, self.width, self.offset = data, width, 0

    def bytes(self, count):
        if count != self.width or self.offset + count > len(self.data):
            raise ValueError("Unexpected byte request")
        self.offset += count
        return bytes(self.data[self.offset - count : self.offset])


def check():
    sys.path.insert(0, str(ROOT))
    from Python.Set5.arithmetic import is_probable_prime

    dll, env = build_csharp_harness("curve-paired-tape", HARNESS)
    expected, records, manifest = [], [], []
    with tempfile.TemporaryDirectory() as raw:
        folder = Path(raw)
        for p, label, left, right in cases():
            name = f"{p.bit_length()}-{label}.bin"
            width, data, stages = tape(p, (left, right))
            (folder / name).write_bytes(data)
            manifest.append({"P": str(p), "File": name, "Width": width})
            for manual in (False, True):
                stream = Tape(data, width)
                for route, (answer, offset) in zip((manual, True), stages, strict=True):
                    try:
                        accepted = is_probable_prime(p, manual=route, entropy=stream)
                        result = "accept" if accepted else "reject"
                    except RuntimeError as error:
                        if "reliability budget" not in str(error):
                            raise
                        result = "exhausted"
                    expected.append(
                        dict(name=name, manual=manual, result=answer, offset=offset)
                    )
                    records.append(
                        dict(
                            name=name,
                            manual=manual,
                            result=result,
                            offset=stream.offset,
                        )
                    )
        path = folder / "cases.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        csharp = json.loads(
            subprocess.check_output(["dotnet", str(dll), str(path)], env=env)
        )
    for host, rows in (("Python", records), ("C#", csharp)):
        for wanted, got in itertools.zip_longest(expected, rows):
            if wanted != got:
                raise ValueError(f"{host} mismatch {wanted!r} versus {got!r}")
    digest = hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest()
    return {
        "tapes": len(manifest),
        "pairsPerHost": len(expected) // 2,
        "decisionsPerHost": len(expected),
        "transcriptSha256": digest,
    }


def main():
    receipt = json.loads(
        (ROOT / "docs/benchmarks/curve-paired-admission59-proofs.json").read_text(
            encoding="utf-8"
        )
    )
    for path, digest in receipt["hostSourceSha256LF"].items():
        raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"{path} differs from the reviewed source")
    report = check()
    if report != receipt["nativeResult"]:
        raise ValueError(f"Paired stream transcript changed: {report}")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    entrypoint(main)
