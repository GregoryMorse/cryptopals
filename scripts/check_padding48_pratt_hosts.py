"""Check the Challenge 48 Lucas certificate in both host languages and routes."""

import json
import shutil
import subprocess
import sys

from _common import ROOT, build_csharp_harness, entrypoint

sys.path.insert(0, str(ROOT))
from Python.Set6.rsa import verify_padding48_pratt  # noqa: E402


CSHARP = r'''
using System.Text.Json;
using Cryptopals.Set6;
using Cryptopals;

using var data = JsonDocument.Parse(File.ReadAllText(
    ChallengeData.PathTo("rsa-set6-fixtures.json")));
var entry = data.RootElement.GetProperty("keys").GetProperty("768");
var p = RsaEncoding.HexInteger(entry.GetProperty("p_hex").GetString()!);
var q = RsaEncoding.HexInteger(entry.GetProperty("q_hex").GetString()!);
if (!PrattPadding48.Verify(p, q, false)
    || !PrattPadding48.Verify(p, q, true)
    || PrattPadding48.Verify(p + 2, q, false)
    || PrattPadding48.Verify(p + 2, q, true))
    throw new Exception("C# Lucas validation mismatch");
if (RsaEncoding.FixtureKey(768).Public.Modulus != p * q
    || RsaEncoding.FixtureKeyManual(768).Public.Modulus != p * q)
    throw new Exception("C# RSA fixture validation mismatch");
Console.WriteLine("C# native/manual Lucas certificates pass");
'''


def main() -> None:
    fixture = json.loads((ROOT / "data/rsa-set6-fixtures.json").read_text(encoding="utf-8"))["keys"]["768"]
    p, q = int(fixture["p_hex"], 16), int(fixture["q_hex"], 16)
    for manual in (False, True):
        if not verify_padding48_pratt(p, q, manual=manual):
            raise AssertionError("Python Lucas validation failed")
        if verify_padding48_pratt(p + 2, q, manual=manual):
            raise AssertionError("Python Lucas validation accepted a modified factor")
    executable, environment = build_csharp_harness("padding48-pratt-hosts", CSHARP)
    data_directory = executable.parent / "data"
    data_directory.mkdir(exist_ok=True)
    for name in ("rsa-set6-fixtures.json", "pratt-padding48.json"):
        shutil.copyfile(ROOT / "data" / name, data_directory / name)
    result = subprocess.run(["dotnet", str(executable)], cwd=ROOT,
                            env=environment, capture_output=True, text=True, check=True)
    print("Python native/manual Lucas certificates pass")
    print(result.stdout, end="")


if __name__ == "__main__":
    entrypoint(main)
