"""Deterministic source scalar/candidate loops and their reached-work reports."""

# Isolated native source slices preserve the production method bodies.
# ruff: noqa: E501
from __future__ import annotations

import ast
import copy
import inspect
import json
import re
import textwrap
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_schoof_point_branch_work as branch
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import source_slice

MODULES = (
    "SchoofCandidateListWork",
    "SchoofPointScalarWork",
    "SchoofPointScanWork",
    "SchoofPointTraceWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_point_loop_work.py",)
        + branch.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


class LoopModel(branch.PointModel):
    def bound(self, kind, amount):
        add, _ = self.arithmetic_budget("add")
        double, _ = self.arithmetic_budget("double")
        same, _ = self.arithmetic_budget("same")
        bits = amount.bit_length()
        if kind == "scale":
            return 16 + 19 + bits * (add + double + 2 * bits + 12) + 1, 8 * bits
        finish = 2 + amount * (bits + 4)
        scan = bits + 2 + finish + 1 + amount * (same + add + 4 * bits + 24)
        return scan + bits + 6 + 1, max(10 * amount - 6, 0)

    def call_bound(self, operation, *args):
        try:
            return getattr(self, operation)(*args)
        finally:
            self.total += 1

    def scalar_loop(self, scalar, acc, base):
        bits = scalar.bit_length()
        self.total += bits + 3  # while test and its report bind
        if not scalar:
            return self.finish(acc, 16)
        self.total += 4  # parity test and bind
        if scalar & 1:
            acc = self.call_bound("add", acc, base)
        else:
            self.total += 1  # skipped-add return and its enclosing bind
        base = self.call_bound("double", base)  # including the final unused double
        self.total += bits + 3  # shift, only after double returns
        return self.scalar_loop(scalar >> 1, acc, base)

    def candidate_loop(self, limit, remaining, index, candidate, saved, target, image):
        bits = limit.bit_length()
        self.total += bits + 3
        if not remaining:
            return self.reverse(saved)
        matched = self.call_bound("same", target, candidate)
        if matched:
            saved = [index] + saved
            self.emitted += 1
            self.events.append(event("M-match", (index,)))
        self.total += (index.bit_length() + 4 if matched else 2) + 1
        self.total += bits + 5  # final-candidate guard, before any further add
        if remaining == 1:
            return self.reverse(saved)
        candidate = self.call_bound("add", candidate, image)
        self.total += bits + 3  # index increment after a successful add
        return self.candidate_loop(
            limit, remaining - 1, index + 1, candidate, saved, target, image
        )

    def reverse(self, saved):
        result = []
        for value in saved:
            self.total += value.bit_length() + 4
            result.insert(0, value)
        self.total += 2
        return result

    def loop_invoke(self, kind, left, right, amount):
        self.events, self.total, self.queries, self.emitted = [], 0, 0, 0
        m = self.machine
        entered = len(m.units)
        potential = branch.pair.miss_budget(m.h, len(m.m) - 1, m.width)
        before = potential if m.f is None else 0
        arithmetic, queries = self.bound(kind, amount)
        matches = None
        try:
            if kind == "scale":
                self.total += 17  # initial infinity and bind
                value = self.scalar_loop(amount, branch.INFINITY, left)
                result = {"kind": "point", "value": value}
            else:
                try:
                    matches = self.candidate_loop(
                        amount, amount, 0, branch.INFINITY, [], left, right
                    )
                finally:
                    self.total += 1  # selection bind is reached even when scan fails
                self.total += amount.bit_length() + 6
                result = (
                    {"kind": "selected", "value": matches[0]}
                    if len(matches) == 1
                    else {"kind": "rejected"}
                )
        except branch.SplitValue as error:
            result = {"kind": "split", "value": error.value}
        qbudget = (
            branch.primitive.equality_budget(m.h, m.width)
            + (entered + queries) * (branch.primitive.equality_budget(m.h, m.width) + 1)
            + 1
            + branch.primitive.norm_budget(m.h, len(m.m) - 1, m.width)
            + branch.primitive.inverse_budget(m.h, len(m.m) - 1)
            + 2 * m.width
            + 12
        )
        after = potential if m.f is None else 0
        assert self.queries <= queries and len(m.units) <= entered + queries
        assert self.total + after <= arithmetic + queries * qbudget + before, (
            kind,
            amount,
            self.total,
            arithmetic,
        )
        assert len(m.units) == len(set(m.units))
        return result, matches


class RecordingList(list):
    def append(self, value):
        self.trace.append(event("M-match", (value,)))
        super().append(value)


def python_scan(observed):
    tree = ast.parse(
        textwrap.dedent(inspect.getsource(branch.schoof._trace_on_component))
    )
    statements = next(
        node for node in tree.body[0].body if isinstance(node, ast.Try)
    ).body
    start = next(
        i
        for i, node in enumerate(statements)
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "matches"
    )
    body = copy.deepcopy(statements[start:])
    if observed:
        body[0].value = ast.Call(
            func=ast.Name(id="RecordingList", ctx=ast.Load()), args=[], keywords=[]
        )
    function = ast.FunctionDef(
        name="scan",
        args=ast.arguments(
            posonlyargs=[],
            args=[ast.arg(arg=name) for name in ("ring", "target", "frobenius", "ell")],
            kwonlyargs=[],
            kw_defaults=[],
            defaults=[],
        ),
        body=body,
        decorator_list=[],
    )
    module = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
    scope = {"RecordingList": RecordingList}
    exec(compile(module, "<original-schoof-candidate-loop>", "exec"), scope)
    return scope["scan"]


def python_call(ring, kind, left, right, amount, scan):
    try:
        if kind == "scale":
            return {"kind": "point", "value": ring.scale_point(left, amount)}
        return {"kind": "selected", "value": scan(ring, left, right, amount)}
    except branch.schoof._SplitTorsionComponent as error:
        return {"kind": "split", "value": error.value}
    except ArithmeticError:
        return {"kind": "rejected"}


def native_harness(work):
    project, config, _ = branch.native_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    scalar = source_slice(
        source, "    internal TorsionPoint ScalePoint(", "    internal bool SamePoint("
    )
    observed = re.sub(
        r"\b(ScalePoint|Double|AddPoints)\(",
        lambda match: "Observed" + match[1] + "(",
        scalar,
    )
    scan = source_slice(
        source,
        "        List<int> matches = [];",
        "    private static SchoofCount CountWithResidues(",
    ).rsplit("    }", 1)[0]
    scan_plain = (
        "internal int ScanPlain(TorsionPoint target,TorsionPoint frobenius,int ell){var ring=this;\n"
        + scan
        + "}\n"
    )
    scan_observed = (
        scan_plain.replace("ScanPlain(", "ScanObserved(")
        .replace("ring.SamePoint(", "ring.ObservedSamePoint(")
        .replace("ring.AddPoints(", "ring.ObservedAddPoints(")
        .replace("matches.Add(trace)", "Match(matches,trace)")
    )
    extra = 'private static void Match(List<int> matches,int trace){Observe.Put("M-match",new[]{new BigInteger(trace)});matches.Add(trace);}\n'
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(
        marker, scalar + observed + scan_plain + scan_observed + extra + marker
    )
    path.write_text(code, encoding="utf8")
    program = branch.PROGRAM
    begin, end = (
        program.index("static object Call("),
        program.index("List<object> sessions=[];"),
    )
    program = (
        program[:begin]
        + r"""
static object Call(NativeRing ring,string kind,TorsionPoint left,TorsionPoint right,int amount,bool observed){
 try{if(kind=="scale")return new{kind="point",value=POut(observed?ring.ObservedScalePoint(left,amount):ring.ScalePoint(left,amount))};
 return new{kind="selected",value=observed?ring.ScanObserved(left,right,amount):ring.ScanPlain(left,right,amount)};}
 catch(TorsionSplitRequired error){return new{kind="split",value=EOut(error.Value)};}
 catch(ArithmeticException){return new{kind="rejected"};}
}
"""
        + program[end:]
    )
    program = program.replace(
        "var expected=Call(plain,kind,left,right,false)",
        "int amount=request[3].GetInt32();var expected=Call(plain,kind,left,right,amount,false)",
    ).replace(
        "Call(observed,kind,left,right,true)",
        "Call(observed,kind,left,right,amount,true)",
    )
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256((code + program).encode()).hexdigest()


def cases():
    for row in branch.cases():
        old = row[4]
        infinity, standard, zbad, ybad = (old[i][1] for i in (0, 1, 3, 4))
        other = old[11][2]
        calls = [
            ["scale", point, infinity, scalar]
            for point in (infinity, standard, zbad, ybad)
            for scalar in (0, 1, 2, 3, 8, 31, 257)
        ]
        calls += [
            ["scan", target, image, limit]
            for target, image in (
                (infinity, infinity),
                (standard, infinity),
                (infinity, standard),
                (standard, standard),
                (infinity, zbad),
                (standard, ybad),
                (standard, other),
            )
            for limit in (0, 1, 2, 3, 5)
        ]
        yield row[:4] + [calls]


def decode(result):
    if result["kind"] in ("selected", "rejected"):
        return result
    return branch.decode_result(result)


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-point-loop-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = native_harness(work)
    rows = list(cases())
    matrix, replies = work / "cases.json", work / "replies.json"
    matrix.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/NewtonCacheWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    plain_scan, observed_scan = python_scan(False), python_scan(True)
    operations, result_kinds, sizes, total_work = (
        Counter(),
        Counter(),
        Counter(),
        Counter(),
    )
    splits_after_match = 0
    for row, responses in zip(rows, native, strict=True):
        p, a, b = map(int, (row[0], row[2], row[3]))
        modulus = tuple(map(int, row[1]))
        plain = branch.schoof._TorsionComponent(p, a, b, modulus)
        observed = branch.PointObserve(p, a, b, modulus).observe()
        models = {
            name: LoopModel(p, modulus, a, b, name == "csharp")
            for name in ("python", "csharp")
        }
        for request, response in zip(row[4], responses, strict=True):
            kind, left, right, amount = (
                request[0],
                branch.blocks.point(request[1]),
                branch.blocks.point(request[2]),
                request[3],
            )
            expected = python_call(plain, kind, left, right, amount, plain_scan)
            observed.trace = []
            RecordingList.trace = observed.trace
            with branch.literal_observation():
                actual = python_call(observed, kind, left, right, amount, observed_scan)
            assert actual == expected == decode(response["result"]), (row[:4], request)
            for language, model in models.items():
                result, matches = model.loop_invoke(kind, left, right, amount)
                assert result == expected, (
                    language,
                    row[:4],
                    request,
                    result,
                    expected,
                )
                trace = observed.trace if language == "python" else response["events"]
                assert trace == model.events, (
                    language,
                    kind,
                    row[:4],
                    next(
                        (
                            i
                            for i, (x, y) in enumerate(
                                zip(trace, model.events, strict=False)
                            )
                            if x != y
                        ),
                        None,
                    ),
                )
                cache = (
                    observed.polys._reverse_inverse
                    if language == "python"
                    else tuple(map(int, response["cache"]))
                )
                assert tuple(model.machine.cache) == tuple(cache)
                assert len(model.machine.units) == (
                    len(observed._known_units.entries)
                    if language == "python"
                    else response["units"]
                )
                total_work[language] += model.total
            if kind == "scan":
                if matches is not None:
                    sizes[
                        "missing"
                        if not matches
                        else "unique"
                        if len(matches) == 1
                        else "multiple"
                    ] += 1
                if expected["kind"] == "split" and model.emitted:
                    splits_after_match += 1
            operations[kind] += 1
            result_kinds[expected["kind"]] += 1
    assert (
        all(sizes[name] for name in ("missing", "unique", "multiple"))
        and splits_after_match
    )
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        sessionsPerLanguage=len(rows),
        callsPerLanguage=sum(operations.values()),
        operations=dict(operations),
        resultKinds=dict(result_kinds),
        successfulScanSizes=dict(sizes),
        splitsAfterEarlierMatch=splits_after_match,
        projectedWork={name: str(value) for name, value in total_work.items()},
        sourceSha256=pins,
        nativeSourceSha256=native_hash,
        scalarFinalUnusedDouble=True,
        scanFinalUnusedAddOmitted=True,
        matchWorkRetainedOnFailure=True,
        manualListAndUniqueSelection=True,
        completePreparedAttemptCost=False,
        fullSchoofCost=False,
        fullSEACost=False,
        scope="Nonnegative source scalar loops and isolated candidate scans, including source list/unique guard, exact outputs/split coordinates and point/arithmetic/cache/match event order. Original/instrumented Python/CSharp paths match independently composed reports for both native reduction policies. No preparation, retry, protocol, output-distribution or wall-clock claim.",
    )
    (ROOT / "docs/benchmarks/schoof-point-loop-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
