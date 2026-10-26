"""Full deterministic constructor/point/Frobenius/trace mathematical reports."""

# Source slices preserve the original native arithmetic and control bodies.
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
from types import FunctionType

import check_schoof_constructed_frobenius_work as construction
import check_schoof_point_loop_work as loops
from _common import ROOT, entrypoint
from check_schoof_frobenius_work import PolyObserve
from check_schoof_newton_cache_work import command, event
from check_schoof_quotient_work import charge, source_slice

branch = loops.branch
primitive = branch.primitive
schoof = branch.schoof
MODULES = (
    "SchoofPreparedPointReads",
    "SchoofPreparedFrobeniusFrame",
    "SchoofPreparedTraceBody",
    "SchoofPreparedStartContracts",
    "SchoofPreparedAttemptWork",
    "SchoofConstructedPointAttempt",
    "SchoofPreparedAttemptMeaning",
    "SchoofCompleteAttemptCorrectness",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_prepared_attempt_work.py",)
        + loops.SOURCES
        + construction.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


class CompletePolyObserve(PolyObserve):
    def neg(self, value):
        result = self.polys.neg(value)
        self.trace.extend([event("N-left", value), event("N-value", result)])
        return result


def observed_constructor(p, raw, a, b, root):
    """Original constructors with the same observed arithmetic used later."""
    trace = []
    polynomial_class = schoof._PolynomialQuotient
    original_init = polynomial_class.__init__
    namespace = dict(original_init.__globals__)
    original_inverse = namespace["inverse"]

    def inverse(value, modulus):
        trace.append(event("scalar-inverse-input", (value, modulus)))
        result = original_inverse(value, modulus)
        trace.append(event("scalar-inverse-value", (result,)))
        return result

    namespace["inverse"] = inverse
    exec(
        compile(
            textwrap.dedent(inspect.getsource(original_init)),
            "<observed quotient constructor>",
            "exec",
        ),
        namespace,
    )
    copied = namespace["__init__"]

    def factory(prime, values):
        polys = polynomial_class.__new__(polynomial_class)
        copied(polys, prime, values)
        trace.append(event("constructor-output", polys.modulus))
        return CompletePolyObserve(polys, trace)

    context = schoof._TorsionRing.__init__.__globals__
    original_class = context["_PolynomialQuotient"]
    observed = branch.PointObserve.__new__(branch.PointObserve)
    observed.trace = trace
    accepted = True
    context["_PolynomialQuotient"] = factory
    try:
        try:
            schoof._TorsionComponent.__init__(observed, p, a, b, raw, root)
        except ArithmeticError:
            accepted = False
    finally:
        context["_PolynomialQuotient"] = original_class
    observed._known_units = primitive.Units(observed)
    body = schoof._TorsionComponent._is_zero
    query_globals = dict(body.__globals__)

    def invert(value, modulus, prime):
        trace.append(event("I-input", value))
        try:
            result = schoof._polynomial_inverse_mod(value, modulus, prime)
        except ZeroDivisionError:
            trace.append(event("I-reject", (1,)))
            raise
        trace.append(event("I-value", result))
        return result

    query_globals["_polynomial_inverse_mod"] = invert
    observed.query_body = FunctionType(body.__code__, query_globals)
    return observed, accepted


def python_attempt(observed):
    """The exact source try body, leaving recursive split work to the next gate."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(schoof._trace_on_component)))
    statements = copy.deepcopy(
        next(node for node in tree.body[0].body if isinstance(node, ast.Try)).body
    )
    if observed:
        matches = next(
            node
            for node in statements
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "matches"
        )
        matches.value = ast.Call(
            func=ast.Name(id="RecordingList", ctx=ast.Load()), args=[], keywords=[]
        )
    function = ast.FunctionDef(
        name="attempt",
        args=ast.arguments(
            posonlyargs=[],
            args=[ast.arg(arg=name) for name in ("ring", "field", "ell")],
            kwonlyargs=[],
            kw_defaults=[],
            defaults=[],
        ),
        body=statements,
        decorator_list=[],
    )
    module = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
    namespace = {"RecordingList": loops.RecordingList}
    exec(compile(module, "<original component attempt>", "exec"), namespace)
    return namespace["attempt"]


def python_result(ring, accepted, field, ell, attempt):
    if not accepted:
        return {"kind": "initializationRejected"}
    try:
        return {"kind": "selected", "value": attempt(ring, field, ell)}
    except schoof._SplitTorsionComponent as error:
        return {"kind": "split", "value": error.value}
    except ValueError:
        return {"kind": "fieldRejected"}
    except ArithmeticError:
        return {"kind": "rejected"}


def native_harness(work):
    project, config, _ = loops.native_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    power = source_slice(
        source,
        "    private BigInteger[] PPower(",
        "    internal (TorsionPoint First, TorsionPoint Second) FrobeniusPoints(",
    )
    frob = source_slice(
        source,
        "    internal (TorsionPoint First, TorsionPoint Second) FrobeniusPoints(",
        "    internal TorsionPoint Infinity",
    )
    projection = source_slice(
        source, "    internal TorsionElement Project(", "    private BigInteger[] Norm("
    )
    getters = source_slice(
        source,
        "    internal TorsionElement X =>",
        "    private TorsionElement CurveA =>",
    )
    observed_power = power.replace(
        "private BigInteger[] PPower(", "private BigInteger[] ObservedPPower(", 1
    ).replace("PMul(", "ObservedPMul(")
    observed_power = observed_power.replace(
        "        BigInteger[] result = [1];",
        '        Observe.Put("power-input",value);Observe.Put("power-exponent",new BigInteger[]{exponent});\n        BigInteger[] result = [1];',
    )
    observed_power = observed_power.replace(
        "        return result;",
        '        Observe.Put("power-value",result);return result;',
    )
    observed_project = (
        projection.replace(
            "TorsionElement Project(", "TorsionElement ObservedProject(", 1
        )
        .replace("Reduce(", "ObservedReduction(")
        .replace("PAdd(", "ObservedPAdd(")
        .replace("PMul(", "ObservedPMul(")
    )
    observed_frob = (
        frob.replace("FrobeniusPoints(", "ObservedFrobeniusPoints(", 1)
        .replace("PPower(", "ObservedPPower(")
        .replace("PMul(", "ObservedPMul(")
        .replace("Project(", "ObservedProject(")
        .replace("X.Constant", "ObservedX.Constant")
        .replace("PPower(F,", "PPower(ObservedF,")
    )
    observed_getters = (
        getters.replace("TorsionElement X =>", "TorsionElement ObservedX =>")
        .replace("TorsionElement Y =>", "TorsionElement ObservedY =>")
        .replace("Reduce(", "ObservedReduction(")
    )
    attempt = source_slice(
        source,
        "    private static int TraceOnComponentWithoutSplit(",
        "    private static SchoofCount CountWithResidues(",
    )
    attempt = re.sub(
        r"private static int TraceOnComponentWithoutSplit\(TorsionRing ring, BigInteger field, int ell\)",
        "internal int FullAttemptPlain(BigInteger field, int ell)",
        attempt,
        count=1,
    )
    brace = attempt.index("{")
    attempt = attempt[: brace + 1] + "var ring=this;" + attempt[brace + 1 :]
    observed_attempt = attempt.replace("FullAttemptPlain(", "FullAttemptObserved(")
    for name in ("FrobeniusPoints", "ScalePoint", "AddPoints", "SamePoint"):
        observed_attempt = observed_attempt.replace(
            "ring." + name + "(", "ring.Observed" + name + "("
        )
    observed_attempt = observed_attempt.replace(
        "ring.X, ring.Y", "ring.ObservedX, ring.ObservedY"
    ).replace("matches.Add(trace)", "Match(matches,trace)")
    extra = """private BigInteger[]? yRoot;
internal void SetRoot(BigInteger[]? value){yRoot=value;}
private BigInteger[] ObservedReduction(BigInteger[] values){BigInteger[] output=Reduce(values);Observe.Put("R-input",values);Observe.Put("R-value",output);Observe.Put("R-cache",PlainCache);return output;}
"""
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(
        marker,
        extra
        + getters
        + observed_getters
        + projection
        + observed_project
        + power
        + observed_power
        + frob
        + observed_frob
        + attempt
        + observed_attempt
        + marker,
    )
    fmarker = "_observedF??=Reduce([b,a,0,1])"
    assert code.count(fmarker) == 1
    code = code.replace(fmarker, "_observedF??=ObservedReduction([b,a,0,1])")
    original = (
        "internal NativeRing(BigInteger p,BigInteger[] m){_polys=new(p);_modulus=m;}"
    )
    assert code.count(original) == 1
    field = source_slice(
        source,
        "    private readonly BigInteger[] _modulus =",
        "    private BigInteger[] _reverseInverse",
    )
    expression = (
        field.split("=", 1)[1]
        .strip()
        .removesuffix(";")
        .replace("prime", "p")
        .replace("divisionPolynomial", "m")
    )
    observed_expression = expression.replace(
        "NumberTheory.Inverse(", "NumberTheory.ObservedScalarInverse("
    ).replace(".Mul(", ".ObservedConstructorMultiply(")
    ctor = (
        "internal NativeRing(BigInteger p,BigInteger[] m,bool observe=false){_polys=new(p);if(observe){_modulus="
        + observed_expression
        + ";}else{_modulus="
        + expression
        + ";}}\ninternal BigInteger[] Modulus=>_modulus;"
    )
    code = code.replace(original, ctor)
    marker = "}\ninternal sealed class NativeRing"
    assert code.count(marker) == 1
    code = code.replace(
        marker,
        """internal BigInteger[] ObservedConstructorMultiply(BigInteger[] left,BigInteger[] right){Observe.Put("constructor-mul-input",left);Observe.Put("constructor-inverse",right);BigInteger[] result=Mul(left,right);Observe.Put("constructor-output",result);return result;}
"""
        + marker,
    )
    marker = "internal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(
        marker,
        marker
        + """internal static BigInteger ObservedScalarInverse(BigInteger value,BigInteger modulus){Observe.Put("scalar-inverse-input",new[]{value,modulus});BigInteger result=Inverse(value,modulus);Observe.Put("scalar-inverse-value",new[]{result});return result;}
""",
    )
    path.write_text(code, encoding="utf8")
    program = r"""
using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
static BigInteger[] V(JsonElement x)=>x.EnumerateArray().Select(v=>BigInteger.Parse(v.GetString()!)).ToArray();
static object E(TorsionElement x)=>new[]{x.Constant.Select(v=>v.ToString()).ToArray(),x.TimesY.Select(v=>v.ToString()).ToArray()};
static object Call(NativeRing ring,BigInteger field,int ell,bool observed){
 try{return new{kind="selected",value=observed?ring.FullAttemptObserved(field,ell):ring.FullAttemptPlain(field,ell)};}
 catch(TorsionSplitRequired error){return new{kind="split",value=E(error.Value)};}
 catch(ArgumentException){return new{kind="fieldRejected"};}
 catch(ArithmeticException){return new{kind="rejected"};}
}
List<object> replies=[];
foreach(var row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!),a=BigInteger.Parse(row[2].GetString()!),b=BigInteger.Parse(row[3].GetString()!),field=BigInteger.Parse(row[5].GetString()!);
 BigInteger[] raw=V(row[1]);BigInteger[]? root=row[4].ValueKind==JsonValueKind.Null?null:V(row[4]);int ell=row[6].GetInt32();
 NativeRing plain=new(p,raw);Observe.Events=[];NativeRing observed=new(p,raw,true);
 foreach(var ring in new[]{plain,observed}){ring.Configure(a,b);ring.SetRoot(root);}
 object expected=Call(plain,field,ell,false),actual=Call(observed,field,ell,true);
 if(JsonSerializer.Serialize(expected)!=JsonSerializer.Serialize(actual)||!plain.PlainCache.SequenceEqual(observed.PlainCache)||plain.PlainReady!=observed.ObservedReady||plain.UnitCount!=observed.UnitCount)throw new Exception("complete attempt instrumentation mismatch");
 replies.Add(new{result=actual,cache=observed.PlainCache.Select(v=>v.ToString()).ToArray(),ready=observed.ObservedReady,units=observed.UnitCount,events=Observe.Events});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
"""
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256((code + program).encode()).hexdigest()


def complete_model(p, raw, a, b, root, field, ell, csharp):
    initialized, initial_work, height, width, prep, accepted = (
        construction.complete_model(p, raw, a, b, root, 0, csharp)
    )
    initial_work -= (
        prep.work
    )  # the sentinel's even-field branch was not part of initialization
    trace = list(initialized["events"])
    prep.trace, prep.work = [], 0
    model = loops.LoopModel(p, prep.m, a, b, csharp)
    m = model.machine
    m.h, m.width = height, width
    result = {"kind": "initializationRejected"}
    work = initial_work + 4
    point_getter_cache_changed = False
    stage = "initialization"
    if accepted:
        before = prep.cache
        x = prep.reduce((0, 1)) if csharp else prep.x
        if not csharp:
            prep.work += 2
        if prep.root is None:
            y = ((), (1,))
            prep.work += 4
        else:
            y = (prep.reduce(prep.root) if csharp else prep.root, ())
            prep.work += 4 if csharp else 6
        point = ((x, ()), y, branch.ONE)
        prep.work += 16
        point_work = prep.work
        point_getter_cache_changed = prep.cache != before
        prep.work = 0
        images = None
        if field % 2 == 0:
            prep.work += charge(field, 2) + 3
        elif field < 0:
            if csharp:
                prep.reduce((0, 1))
            else:
                prep.work += 2
            prep.work += charge(field, 2) + 3 + charge(field, 0) + 2
        else:
            images = prep.frobenius(field)
        work += point_work + prep.work + 2  # point/Frobenius report binds
        trace += prep.trace
        if images is None:
            result = {"kind": "fieldRejected"}
            work += 8
        else:
            m.cache, m.f = prep.cache, prep.f
            model.total, model.queries, model.events, model.emitted = 0, 0, [], 0
            try:
                try:
                    model.total += charge(field, ell) + 7
                    model.total += 17
                    stage = "scalar"
                    try:
                        scaled = model.scalar_loop(field % ell, branch.INFINITY, point)
                    finally:
                        model.total += 1
                    stage = "target"
                    target = model.call_bound("add", images[1], scaled)
                    model.total += 25
                    stage = "scan"
                    try:
                        matches = model.candidate_loop(
                            ell, ell, 0, branch.INFINITY, [], target, images[0]
                        )
                    finally:
                        model.total += 1
                    model.total += ell.bit_length() + 6
                    result = (
                        {"kind": "selected", "value": matches[0]}
                        if len(matches) == 1
                        else {"kind": "rejected"}
                    )
                finally:
                    model.total += 1  # result wrapping binds even a split
                model.total += 8
            except branch.SplitValue as error:
                result = {"kind": "split", "value": error.value}
            work += model.total
            trace += model.events
    m.cache, m.f = (
        (m.cache, m.f) if accepted and images is not None else (prep.cache, prep.f)
    )
    queries = 8 * ((max(field, 0) % ell).bit_length()) + 6 + max(10 * ell - 6, 0)
    add, _ = model.arithmetic_budget("add")
    scan, _ = model.bound("scan", ell)
    scale, _ = model.bound("scale", max(field, 0) % ell)
    remainder = (abs(field).bit_length() + ell.bit_length() + 1) ** 2 + 6
    body = remainder + (scale + (add + (24 + scan + 1) + 1) + 1) + 1
    norm_map = width * ((2 * height + 1) ** 2 + (3 * height + 1) ** 2 + 4) + 1
    norm_bound = (
        construction.inverse_budget(height)
        + (2 * height + 1) ** 2
        + (construction.budgets(height, width)[0] if csharp else norm_map)
        + width
        + 6
    )
    init_bound = construction.initialization_budget(
        csharp, height, len(prep.m) - 1, width
    ) + (construction.miss_budget(height, len(prep.m) - 1, width) if csharp else 0)
    read_bound = 2 * construction.reduce_budget(height, len(prep.m) - 1, width) + 20
    bound = (
        norm_bound
        + init_bound
        + read_bound
        + construction.entry_budget(
            height, len(prep.m) - 1, width, abs(field).bit_length()
        )
        + body
        + 15
    )
    qbudget = (
        primitive.equality_budget(height, width)
        + queries * (primitive.equality_budget(height, width) + 1)
        + 1
        + primitive.norm_budget(height, len(prep.m) - 1, width)
        + primitive.inverse_budget(height, len(prep.m) - 1)
        + 2 * width
        + 12
    )
    after = (
        construction.miss_budget(height, len(prep.m) - 1, width) if m.f is None else 0
    )
    assert work + after <= bound + queries * qbudget, (csharp, field, ell, work, bound)
    assert len(m.units) <= queries and len(m.units) == len(set(m.units))
    return dict(
        result=result,
        events=trace,
        cache=tuple(m.cache),
        ready=m.f is not None,
        units=len(m.units),
        work=work,
        pointGetterCacheChanged=point_getter_cache_changed,
        failureStage=stage if result["kind"] == "split" else None,
        earlierMatches=model.emitted if accepted and images is not None else 0,
        accepted=accepted,
    )


def cases():
    for p in (17, 257):
        # Work-domain boundaries: a target split, and a later split after
        # storing a match. Geometry is an additional correctness domain.
        yield p, (p, 6, -3), 0, 1, None, p, 5, False
        yield p, (p, -3, -3), 0, 1, None, p, p, False
        for a, b, ell in ((2, 3, 5), (3, -4, 5)):
            original = schoof.division_polynomial(ell, a, b, p)
            raw = tuple(
                -3 * value + p * (-1) ** i for i, value in enumerate(original[:-1])
            ) + (-3 * original[-1],)
            yield p, raw, a, b, None, p, ell, False
        yield p, (p, -3), 0, 1, None, -(2**129 + 1), 3, False
        yield p, (p, -3), 0, 1, None, 2**130, 3, False
        for lead in (1, -3):
            raw = (p, lead)  # x=0, y^2=1, exact order three on y^2=x^3+1
            for root in (None, (1,), (-1,), (2,)):
                for field in (-1, 0, 1, p):
                    yield p, raw, 0, 1, root, field, 3, root == (2,)
        for d in (7, 95, 96, 97):
            raw = tuple(-3 * (i * i + 3 * i + 5) + p * (-1) ** i for i in range(d)) + (
                -3,
            )
            for ell in (3, 5):
                yield p, raw, -p + 3, 2 * p - 4, None, p, ell, False
        for p0, raw, a, b, root, invalid in construction.cases():
            if p0 == p and root is not None:
                yield p, raw, a, b, root, p, 3, invalid
    p = 2**127 - 1
    yield p, (-3 * 2**256 + 5, -3), -3, 5, None, 17, 3, False


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-prepared-attempt-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = native_harness(work)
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
                for p, raw, a, b, root, field, ell, invalid in fixtures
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
    plain_attempt, observed_attempt = python_attempt(False), python_attempt(True)
    counts = {name: Counter() for name in ("python", "csharp")}
    stages, projected_work, max_precision = Counter(), Counter(), Counter()
    getter_cache_changes = splits_after_match = intentional_root_differences = 0
    for fixture, response in zip(fixtures, native, strict=True):
        p, raw, a, b, root, field, ell, invalid = fixture
        plain = schoof._TorsionComponent.__new__(schoof._TorsionComponent)
        plain_accepted = True
        try:
            schoof._TorsionComponent.__init__(plain, p, a, b, raw, root)
        except ArithmeticError:
            plain_accepted = False
        observed, observed_accepted = observed_constructor(p, raw, a, b, root)
        loops.RecordingList.trace = observed.trace
        expected = python_result(plain, plain_accepted, field, ell, plain_attempt)
        with branch.literal_observation():
            actual = python_result(
                observed, observed_accepted, field, ell, observed_attempt
            )
        assert actual == expected, fixture
        models = {
            name: complete_model(p, raw, a, b, root, field, ell, name == "csharp")
            for name in counts
        }
        for language, model in models.items():
            native_result = (
                expected
                if language == "python"
                else (
                    loops.decode(response["result"])
                    if response["result"]["kind"] == "split"
                    else response["result"]
                )
            )
            assert model["result"] == native_result, (
                language,
                fixture,
                model["result"],
                native_result,
            )
            trace = observed.trace if language == "python" else response["events"]
            assert trace == model["events"], (
                language,
                fixture,
                next(
                    (
                        i
                        for i, (left, right) in enumerate(
                            zip(trace, model["events"], strict=False)
                        )
                        if left != right
                    ),
                    None,
                ),
                len(trace),
                len(model["events"]),
            )
            cache = (
                observed.polys._reverse_inverse
                if language == "python"
                else tuple(map(int, response["cache"]))
            )
            units = (
                len(observed._known_units.entries)
                if language == "python"
                else response["units"]
            )
            ready = True if language == "python" else response["ready"]
            assert (
                tuple(cache) == model["cache"]
                and units == model["units"]
                and ready == model["ready"]
            )
            counts[language][native_result["kind"]] += 1
            projected_work[language] += model["work"]
            max_precision[language] = max(max_precision[language], len(model["cache"]))
            if model["failureStage"]:
                stages[language + "-" + model["failureStage"]] += 1
            splits_after_match += (
                model["result"]["kind"] == "split" and model["earlierMatches"] > 0
            )
            getter_cache_changes += model["pointGetterCacheChanged"]
        if not invalid:
            assert models["python"]["result"] == models["csharp"]["result"], fixture
        else:
            intentional_root_differences += (
                models["python"]["result"] != models["csharp"]["result"]
            )
    assert getter_cache_changes and intentional_root_differences and splits_after_match
    assert all(
        stages[name + "-" + stage]
        for name in counts
        for stage in ("scalar", "target", "scan")
    )
    assert all(
        counts[name]["selected"]
        and counts[name]["split"]
        and counts[name]["fieldRejected"]
        for name in counts
    )
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == value
        for name, value in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerLanguage=len(fixtures),
        resultKinds={name: dict(value) for name, value in counts.items()},
        failureStages=dict(stages),
        pointGetterCacheChangesBeforeFrobenius=getter_cache_changes,
        splitsAfterEarlierMatch=splits_after_match,
        intentionalInvalidRootDifferences=intentional_root_differences,
        maximumCachePrecision=dict(max_precision),
        projectedWork={name: str(value) for name, value in projected_work.items()},
        nativeSourceSha256=native_hash,
        sourceSha256=pins,
        fullPreparedAttemptCost=True,
        contextsAndStartingInvariantsDerived=True,
        constructorNormalizationIncluded=True,
        initialGettersPrecedeFrobenius=True,
        remainderAndScanSetupCharged=True,
        allFailurePrefixesCharged=True,
        nativeInvalidRootPoliciesPreserved=True,
        retryCostComplete=False,
        fullSchoofCost=False,
        fullSEACost=False,
        scope="Complete deterministic fresh component attempts from original signed nonmonic inputs: actual constructors, point getters, signed Frobenius, remainder, scalar/target/candidate loops and unique-match guard. Original/instrumented Python and CSharp source agree with independent composed mathematical reports on outputs, each exact split coordinate, all polynomial/pair/query/match/cache events and final state. Python's eager invalid-root rejection and CSharp's unchanged raw-root constructor policy are deliberately preserved. Full factor/sign retries, whole counters/controllers, parameter/asymptotic bounds and native allocator/ABI/wall time remain separate.",
    )
    (ROOT / "docs/benchmarks/schoof-prepared-attempt-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        json.dumps(
            {key: value for key, value in receipt.items() if key != "sourceSha256"}
        )
    )


if __name__ == "__main__":
    entrypoint(main)
