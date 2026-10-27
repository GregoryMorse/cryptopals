"""One-time derivative/cubic prechecks and the reached initial trace state."""

# Exact isolated source slices retain production formatting.
# ruff: noqa: E501
from __future__ import annotations

import ast
import copy
import inspect
import json
import textwrap
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from unittest.mock import patch

import check_schoof_prepared_attempt_work as prepared
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import charge, source_slice

construction, loops, branch = prepared.construction, prepared.loops, prepared.branch
euclid, schoof = prepared.primitive.euclid, prepared.schoof
MODULES = (
    "SchoofReducedTraceOperands",
    "SchoofDerivativeWork",
    "SchoofOddTorsionChecksWork",
    "SchoofVerifiedInitialAttemptWork",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_odd_torsion_checks_work.py",)
        + prepared.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def python_checks(trace=None):
    tree = ast.parse(textwrap.dedent(inspect.getsource(schoof._trace_mod_prime)))
    statements = [
        copy.deepcopy(node) for node in tree.body[0].body if isinstance(node, ast.Try)
    ]
    assert len(statements) == 2
    function = ast.FunctionDef(
        name="checks",
        args=ast.arguments(
            posonlyargs=[],
            args=[ast.arg("ring"), ast.arg("field")],
            kwonlyargs=[],
            kw_defaults=[],
            defaults=[],
        ),
        body=statements,
        decorator_list=[],
    )
    module = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
    namespace = dict(schoof._trace_mod_prime.__globals__)
    if trace is not None:

        def derivative(values, p):
            raw = tuple(i * value for i, value in enumerate(values) if i)
            result = schoof._polynomial_derivative(values, p)
            trace.extend(
                [
                    event("D-input", values),
                    event("D-raw", raw),
                    event("D-value", result),
                ]
            )
            return result

        def inverse(value, modulus, p):
            trace.append(event("I-input", value))
            try:
                result = schoof._polynomial_inverse_mod(value, modulus, p)
            except ZeroDivisionError:
                trace.append(event("I-reject", (1,)))
                raise
            trace.append(event("I-value", result))
            return result

        namespace.update(
            _polynomial_derivative=derivative, _polynomial_inverse_mod=inverse
        )
    exec(compile(module, "<original odd-torsion prechecks>", "exec"), namespace)
    return namespace["checks"]


def python_call(ring, accepted, field, ell, checks, attempt):
    if not accepted:
        return {"kind": "initializationRejected"}
    try:
        checks(ring, ring.polys.prime)
    except ArithmeticError as error:
        if "not separable" in str(error):
            return {"kind": "squarefreeRejected"}
        if "two-torsion" in str(error):
            return {"kind": "cubicRejected"}
        raise
    return prepared.python_result(ring, True, field, ell, attempt)


def native_harness(work):
    project, config, _ = prepared.native_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    checks = source_slice(
        source,
        "    internal void VerifySquarefree()",
        "    private static bool SamePoly(",
    )
    observed = checks.replace(
        "VerifySquarefree()", "ObservedVerifySquarefree()"
    ).replace("VerifyOddTorsionYUnit()", "ObservedVerifyOddTorsionYUnit()")
    observed = observed.replace(
        "_polys.InverseMod(derivative, _modulus)", "ObservedNormInverse(derivative)"
    )
    observed = observed.replace(
        "_polys.InverseMod(F, _modulus)", "ObservedNormInverse(ObservedF)"
    )
    marker = "                .Select(index => index * _modulus[index]));"
    assert observed.count(marker) == 1
    observed = observed.replace(
        marker,
        marker
        + '\nObserve.Put("D-input",_modulus);Observe.Put("D-raw",Enumerable.Range(1,_modulus.Length-1).Select(index=>index*_modulus[index]).ToArray());Observe.Put("D-value",derivative);',
    )
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(marker, checks + observed + marker)
    path.write_text(code, encoding="utf8")
    path = work / "Program.cs"
    program = path.read_text(encoding="utf8")
    marker = (
        "static object Call(NativeRing ring,BigInteger field,int ell,bool observed){"
    )
    assert program.count(marker) == 1
    program = program.replace(
        marker,
        marker
        + """
 try{if(observed)ring.ObservedVerifySquarefree();else ring.VerifySquarefree();}
 catch(ArithmeticException){return new{kind="squarefreeRejected"};}
 try{if(observed)ring.ObservedVerifyOddTorsionYUnit();else ring.VerifyOddTorsionYUnit();}
 catch(ArithmeticException){return new{kind="cubicRejected"};}
""",
    )
    path.write_text(program, encoding="utf8")
    return project, config, sha256((code + program).encode()).hexdigest()


def derivative_model(p, values):
    raw = tuple(i * value for i, value in enumerate(values) if i)
    value = euclid.normalize(raw, p)
    work = sum(charge(i, value) + 3 for i, value in enumerate(values) if i) + 1
    work += (
        euclid.norm_cost(p, raw)
        + euclid.trim_checks(tuple(v % p for v in raw))
        + len(values)
        + 4
    )
    degree, h = (
        len(values) - 1,
        max(p.bit_length(), *(abs(v).bit_length() for v in values)),
    )
    bound = (
        degree
        * (
            (degree.bit_length() + h + 1) ** 2
            + (degree.bit_length() + 2 * h + 1) ** 2
            + 7
        )
        + 10
    )
    assert work <= bound
    return (
        value,
        work,
        [event("D-input", values), event("D-raw", raw), event("D-value", value)],
    )


def checks_model(machine, accepted):
    if not accepted:
        return dict(status="initializationRejected", work=0, rows=0, fills=0)
    machine.trace, machine.work = [], 0
    d = len(machine.m) - 1
    derivative, work, events = derivative_model(machine.p, machine.m)
    machine.trace += events
    machine.work += work + 8
    rows = 0

    def invert(value):
        nonlocal rows
        machine.trace.append(event("I-input", value))
        recorder = euclid.Recorder(
            machine.p, machine.m, value, False, True, not machine.csharp
        )
        answer = euclid.reference(recorder, machine.m, value)
        recorder.done(answer is not None)
        rows += len(recorder.states) - 1
        machine.work += recorder.cost
        assert recorder.cost <= prepared.primitive.inverse_budget(machine.h, d)
        machine.trace.append(
            event("I-reject", (1,)) if answer is None else event("I-value", answer)
        )
        return answer

    before = (
        construction.miss_budget(machine.h, d, machine.width)
        if machine.f is None
        else 0
    )
    first = invert(derivative)
    fills = 0
    if first is None:
        status = "squarefreeRejected"
    else:
        fills = int(machine.f is None)
        f = machine.load()
        answer = invert(f)
        machine.work += 8
        status = "accepted" if answer is not None else "cubicRejected"
    after = (
        construction.miss_budget(machine.h, d, machine.width)
        if machine.f is None
        else 0
    )
    h = machine.h
    bound = (
        d * ((d.bit_length() + h + 1) ** 2 + (d.bit_length() + 2 * h + 1) ** 2 + 7) + 10
    )
    bound += 2 * prepared.primitive.inverse_budget(h, d) + 18
    assert machine.work + after <= bound + before, (
        machine.csharp,
        machine.m,
        machine.work,
        bound,
    )
    return dict(status=status, work=machine.work, rows=rows, fills=fills)


def complete_model(fixture, csharp):
    p, raw, a, b, root, field, ell, _ = fixture
    original = construction.complete_model
    captured = {}

    def prechecked_initialization(p0, raw0, a0, b0, root0, sentinel, host):
        initialized, work, h, width, machine, accepted = original(
            p0, raw0, a0, b0, root0, sentinel, host
        )
        # Remove only the old model's even-field sentinel, as its existing
        # complete-attempt caller does. Reuse the actual initialized state.
        work -= machine.work
        checked = checks_model(machine, accepted)
        captured.update(checked)
        initialized["events"] += machine.trace
        machine.trace, machine.work = [], 0
        return initialized, work, h, width, machine, checked["status"] == "accepted"

    with patch.object(construction, "complete_model", prechecked_initialization):
        result = prepared.complete_model(p, raw, a, b, root, field, ell, csharp)
    if captured["status"] != "accepted":
        result["result"] = {"kind": captured["status"]}
    result["checks"] = captured
    if result["result"]["kind"] == "split":
        degree = (
            len(euclid.normalize(tuple(v * pow(raw[-1], -1, p) for v in raw), p)) - 1
        )
        for coordinate in result["result"]["value"]:
            assert tuple(coordinate) == euclid.normalize(coordinate, p)
            assert len(coordinate) <= degree
            assert all(abs(v).bit_length() <= p.bit_length() for v in coordinate)
    return result


def cases():
    yield from prepared.cases()
    for p in (5, 17, 257):
        for raw in ((0, 0, 1), (1, -2, 1), (1, 1), (0, 1)):
            yield p, raw, 0, 0, None, p, 3, False
    yield 5, (1, 0, 0, 0, 0, 1), 2, 3, None, 5, 3, False


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-odd-torsion-checks-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, source_hash = native_harness(work)
    fixtures = list(cases())
    matrix, replies = work / "cases.json", work / "replies.json"
    matrix.write_text(
        json.dumps(
            [
                [
                    str(p),
                    list(map(str, raw)),
                    str(a),
                    str(b),
                    None if root is None else list(map(str, root)),
                    str(field),
                    ell,
                ]
                for p, raw, a, b, root, field, ell, _ in fixtures
            ]
        ),
        encoding="utf8",
    )
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/NewtonCacheWork.dll", matrix, replies)
    native = json.loads(replies.read_text(encoding="utf8"))
    plain_attempt, observed_attempt = (
        prepared.python_attempt(False),
        prepared.python_attempt(True),
    )
    plain_checks = python_checks()
    results = {host: Counter() for host in ("python", "csharp")}
    checks = {host: Counter() for host in results}
    fills, rows, failures, precision = Counter(), Counter(), Counter(), Counter()
    for fixture, response in zip(fixtures, native, strict=True):
        p, raw, a, b, root, field, ell, invalid = fixture
        plain = schoof._TorsionComponent.__new__(schoof._TorsionComponent)
        accepted = True
        try:
            schoof._TorsionComponent.__init__(plain, p, a, b, raw, root)
        except ArithmeticError:
            accepted = False
        observed, observed_accepted = prepared.observed_constructor(p, raw, a, b, root)
        loops.RecordingList.trace = observed.trace
        expected = python_call(plain, accepted, field, ell, plain_checks, plain_attempt)
        with branch.literal_observation():
            actual = python_call(
                observed,
                observed_accepted,
                field,
                ell,
                python_checks(observed.trace),
                observed_attempt,
            )
        assert actual == expected, fixture
        models = {host: complete_model(fixture, host == "csharp") for host in results}
        for host, model in models.items():
            native_result = (
                expected
                if host == "python"
                else (
                    loops.decode(response["result"])
                    if response["result"]["kind"] == "split"
                    else response["result"]
                )
            )
            assert native_result == model["result"], (
                host,
                fixture,
                native_result,
                model["result"],
            )
            trace = observed.trace if host == "python" else response["events"]
            assert trace == model["events"], (
                host,
                fixture,
                next(
                    (
                        i
                        for i, (x, y) in enumerate(zip(trace, model["events"], strict=False))
                        if x != y
                    ),
                    None,
                ),
                len(trace),
                len(model["events"]),
            )
            cache = (
                observed.polys._reverse_inverse
                if host == "python"
                else tuple(map(int, response["cache"]))
            )
            units = (
                len(observed._known_units.entries)
                if host == "python"
                else response["units"]
            )
            ready = True if host == "python" else response["ready"]
            assert (
                tuple(cache) == model["cache"]
                and units == model["units"]
                and ready == model["ready"]
            ), (host, fixture)
            results[host][native_result["kind"]] += 1
            checks[host][model["checks"]["status"]] += 1
            fills[host] += model["checks"]["fills"]
            rows[host] += model["checks"]["rows"]
            precision[host] = max(precision[host], len(cache))
            if native_result["kind"] == "split":
                failures[host] += 1
        if not invalid:
            assert models["python"]["result"] == models["csharp"]["result"], fixture
    assert all(
        checks[host]["squarefreeRejected"]
        and checks[host]["cubicRejected"]
        and checks[host]["accepted"]
        and failures[host]
        for host in results
    )
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == pin
        for name, pin in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        callsPerLanguage=len(fixtures),
        pureMathematicsOnly=True,
        sourceSha256=pins,
        nativeSourceSha256=source_hash,
        resultKinds={host: dict(counts) for host, counts in results.items()},
        checkKinds={host: dict(counts) for host, counts in checks.items()},
        cubicFills=dict(fills),
        inverseRows=dict(rows),
        actualFailedCoordinatesChecked=dict(failures),
        maximumCachePrecision=dict(precision),
        scope="Original/instrumented one-time derivative/cubic checks followed by the original full trace attempt on their actual reached state. Independent manual reports compare every constructor, derivative, inverse, getter, polynomial, pair, query and match event and final state. Check costs retain rejection prefixes and cubic potential. All actual split payloads are canonical and below component degree. No retry-tree or whole-counter cost closure is claimed.",
    )
    destination = ROOT / "docs/benchmarks/schoof-odd-torsion-checks-work-checks.json"
    destination.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf8")
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
