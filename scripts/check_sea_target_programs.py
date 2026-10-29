"""Source-order evidence for pure eta target arithmetic and rejection prefixes.

This checks the outer shared-register schedule, not numerical RC4/protocol
behavior. Primitive numerical bodies have separate pinned component checks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from hashlib import sha256
from types import SimpleNamespace

from _common import ROOT, entrypoint
from check_sea_elkies_partials import block

from Python.Set8.sea_proposal import generic_proposal

WORK = ROOT / "outputs/research/sea-target-programs"
MODULES = (
    "SEAProgramSeal",
    "SEAProgramWork",
    "SEAProgramSemantics",
    "SEAProgramDomain",
    "SEAGenericTargetProgram",
    "SEAScalarTargetWork",
    "SEAQuotientTargetWork",
    "SEAQuotientTargetSemantics",
    "SEATargetInputs",
)


class StopProbe(Exception):
    pass


def python_schedule(request):
    events = []

    def emit(*step):
        events.append(list(step))
        if request["fail"] == len(events):
            raise StopProbe
        return len(events) + 2

    ops = SimpleNamespace(
        constant=lambda n: emit("constant", str(n)),
        neg=lambda a: emit("neg", a),
        power=lambda a, n: emit("power", a, n),
        partial=lambda a, b, dx, dy: emit("partial", a, b, dx, dy),
        **{
            name: (lambda a, b, name=name: emit(name, a, b))
            for name in ("add", "sub", "mul", "div")
        },
    )
    try:
        outputs = list(generic_proposal(ops, request["ell"], request["s"], 0, 1, 2))
    except StopProbe:
        outputs = None
    return dict(events=events, outputs=outputs)


def lean_schedule(request):
    text = (ROOT / "lean/SEAGenericTargetProgram.lean").read_text(encoding="utf8")
    body = text.split("def code ", 1)[1].split("def outputs", 1)[0]

    def payload(term):
        term = term.strip("() ")
        if term in ("ell", "s"):
            return request[term]
        if term == "12/s":
            return 12 // request["s"]
        return int(term)

    events = []
    for line in body.splitlines()[1:]:
        term = line.split("--", 1)[0].strip().rstrip(",")
        if not term.startswith("."):
            continue
        if term.startswith(".constant"):
            step = ["constant", str(payload(term.removeprefix(".constant ")))]
        elif term.startswith(".unary .neg"):
            step = ["neg", int(term.split()[-1])]
        elif term.startswith(".unary (.power"):
            match = re.fullmatch(r"[.]unary [(][.]power (.+)[)] ([0-9]+)", term)
            assert match, term
            step = ["power", int(match[2]), payload(match[1])]
        elif term.startswith(".binary (.partialDerivative"):
            dx, dy, a, b = map(int, re.findall(r"[0-9]+", term))
            step = ["partial", a, b, dx, dy]
        else:
            _, name, a, b = term.split()
            step = [name.removeprefix("."), int(a), int(b)]
        events.append(step)
    assert len(events) == 122
    for index, event in enumerate(events, start=3):
        references = [] if event[0] == "constant" else event[1:2]
        if event[0] in ("add", "sub", "mul", "div", "partial"):
            references = event[1:3]
        assert all(reference < index for reference in references)
    outputs_text = text.split("def outputs : List Nat := ", 1)[1].splitlines()[0]
    outputs = json.loads(outputs_text)
    if request["fail"]:
        return dict(events=events[: request["fail"]], outputs=None)
    return dict(events=events, outputs=outputs)


def csharp_source():
    original = (ROOT / "CSharp/Set8/SeaProposal.cs").read_text(encoding="utf8")
    return (
        r"""using System.Numerics;
using System.Text.Json;
string? line;
while((line=Console.ReadLine())!=null) {
 using var document=JsonDocument.Parse(line);var r=document.RootElement;
 Probe.Events.Clear();Probe.Fail=r.GetProperty("fail").GetInt32();int[]? outputs=null;
 var o=new SeaProposal.Arithmetic<int>(n=>Probe.Emit("constant",n.ToString()),
  (a,b)=>Probe.Emit("add",a,b),(a,b)=>Probe.Emit("sub",a,b),
  (a,b)=>Probe.Emit("mul",a,b),(a,b)=>Probe.Emit("div",a,b),
  a=>Probe.Emit("neg",a),(a,n)=>Probe.Emit("power",a,n),
  (a,b,dx,dy)=>Probe.Emit("partial",a,b,dx,dy));
 try {var value=SeaProposal.Generic(o,r.GetProperty("ell").GetInt32(),
  r.GetProperty("s").GetInt32(),0,1,2);
  outputs=[value.A,value.B,value.Sum];}catch(ProbeStop){}
 Console.WriteLine(JsonSerializer.Serialize(new{events=Probe.Events,outputs}));
}
sealed class ProbeStop:Exception {}
static class Probe {
 internal static List<object[]> Events=new(); internal static int Fail;
 internal static int Emit(params object[] step) {
  Events.Add(step);if(Fail==Events.Count)throw new ProbeStop();return Events.Count+2;
 }
}
static class SeaProposal {
 internal sealed record Arithmetic<T>(Func<BigInteger,T> Constant,Func<T,T,T> Add,
  Func<T,T,T> Sub,Func<T,T,T> Mul,Func<T,T,T> Div,Func<T,T> Neg,Func<T,int,T> Power,
  Func<T,T,int,int,T> Partial);
"""
        + block(original, "internal static (T A, T B, T Sum) Generic<T>(")
        + "\n}\n"
    )


def csharp_schedules(requests):
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "Program.cs").write_text(csharp_source(), encoding="utf8")
    project = WORK / "Mathematics.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        "<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings>"
        "<Nullable>enable</Nullable><TreatWarningsAsErrors>true</TreatWarningsAsErrors>"
        "<UseSharedCompilation>false</UseSharedCompilation></PropertyGroup></Project>\n",
        encoding="utf8",
    )
    config = WORK / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear/></packageSources></configuration>\n",
        encoding="utf8",
    )
    (WORK / ".appdata").mkdir(exist_ok=True)
    env = os.environ | dict(
        DOTNET_CLI_HOME=str(WORK / ".dotnet"),
        DOTNET_CLI_TELEMETRY_OPTOUT="1",
        DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1",
        DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
        DOTNET_ADD_GLOBAL_TOOLS_TO_PATH="false",
        APPDATA=str(WORK / ".appdata"),
        NUGET_PACKAGES=str(WORK / ".nuget"),
        NUGET_HTTP_CACHE_PATH=str(WORK / ".nuget-http"),
        MSBUILDDISABLENODEREUSE="1",
    )
    commands = (
        [
            "dotnet",
            "restore",
            str(project),
            "--configfile",
            str(config),
            "--nologo",
            "-v",
            "quiet",
            "-p:NuGetAudit=false",
        ],
        [
            "dotnet",
            "build",
            str(project),
            "-c",
            "Release",
            "--no-restore",
            "--nologo",
            "-v",
            "quiet",
            "-nodeReuse:false",
        ],
    )
    for command in commands:
        result = subprocess.run(
            command, cwd=WORK, env=env, text=True, encoding="utf8", capture_output=True
        )
        (WORK / (command[1] + ".log")).write_text(
            result.stdout + result.stderr, encoding="utf8"
        )
        assert result.returncode == 0, (result.stdout + result.stderr)[-5000:]
    result = subprocess.run(
        ["dotnet", str(WORK / "bin/Release/net10.0/Mathematics.dll")],
        input="\n".join(map(json.dumps, requests)) + "\n",
        cwd=WORK,
        env=env,
        text=True,
        encoding="utf8",
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr[-5000:]
    values = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(values) == len(requests)
    return values


def pins():
    paths = [
        "scripts/check_sea_target_programs.py",
        "Python/Set8/sea_proposal.py",
        "CSharp/Set8/SeaProposal.cs",
    ]
    paths += [f"lean/{module}.lean" for module in MODULES]
    paths += [
        f"docs/benchmarks/{name}-checks.json"
        for name in ("sea-field-tangent", "sea-elkies-partial", "sea-sparse-partial")
    ]
    return {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    before = pins()
    requests = [
        dict(ell=ell, s=s, fail=0)
        for ell in (3, 5, 7, 11, 19, 2147483647)
        for s in (1, 2, 3, 4, 6, 12, 2147483647)
    ]
    requests += [dict(ell=5, s=6, fail=index) for index in range(1, 123)]
    native = csharp_schedules(requests)
    calls = 0
    for request, actual in zip(requests, native, strict=True):
        expected = lean_schedule(request)
        assert python_schedule(request) == expected, ("Python", request)
        assert actual == expected, ("CSharp", request)
        calls += len(expected["events"])
    assert before == pins(), "Sources changed during validation"
    receipt = dict(
        scope=(
            "Pure generic eta target outer arithmetic schedule; 122 shared "
            "instructions, all synthetic rejection prefixes. Primitive "
            "numerical bodies are checked separately."
        ),
        passed=True,
        pureMathematicsOnly=True,
        sourcesStableDuringRun=True,
        allOrderedOuterCallsChecked=True,
        scenarios=len(requests),
        callsPerHost=calls,
        completeSchedules=42,
        syntheticRejectionPrefixes=122,
        sourceSha256=before,
        formalScope=(
            "Complete manual scalar/whole-quotient target costs and "
            "successful-result semantics, with original eta input bounds. "
            "Regular tangent and classic exceptional target routes remain open."
        ),
    )
    if not args.preflight:
        (ROOT / "docs/benchmarks/sea-target-program-checks.json").write_text(
            json.dumps(receipt, indent=2) + "\n", encoding="utf8"
        )
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"},
            indent=2,
        )
    )


if __name__ == "__main__":
    entrypoint(main)
