"""Complete deterministic factor/sign retry arithmetic, state and bit-work checks.

Trace entries execute the original recursion. Split-resume entries separately
exercise the literal catch-body continuation on an explicit certified nonunit;
they never pretend that its supplied coordinate was reached by a trace visit.
"""

# Native source slices intentionally retain their production statements.
# ruff: noqa: E501
from __future__ import annotations

import argparse
import ast
import copy
import inspect
import json
import textwrap
from collections import Counter
from datetime import UTC, datetime
from functools import cache
from hashlib import sha256
from types import MethodType
from unittest.mock import patch

import check_schoof_odd_torsion_checks_work as checks
import check_schoof_whole_norm_work as whole
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command
from check_schoof_quotient_work import charge, source_slice

proper, prepared, construction = whole.proper, whole.prepared, whole.construction
primitive, euclid, schoof = whole.primitive, whole.euclid, whole.schoof
loops, branch = prepared.loops, prepared.branch
MODULES = (
    "SchoofRetryBudgetShape",
    "SchoofFiniteBudgetCap",
    "SchoofRetryUniformBudget",
    "SchoofInitialRetryStep",
    "SchoofRetryResumeWork",
    "SchoofInitialRetryWork",
    "SchoofInitializedRetryWork",
    "SchoofRawRetryWork",
    "SchoofInitialRetryCorrectness",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_schoof_retry_work.py",)
        + checks.SOURCES
        + whole.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def encoded(value):
    return [[str(v) for v in coordinate] for coordinate in value]


def certified(values):
    return sorted(
        (encoded(value) for value in values),
        key=lambda value: json.dumps(value, separators=(",", ":")),
    )


def snapshot(ring):
    values = getattr(ring._known_units, "entries", ring._known_units)
    # Reading the observer's f property would log a cubic read. Inspect its
    # storage slot so snapshots cannot change the arithmetic event stream.
    cubic = vars(ring).get("_stored_f", vars(ring).get("f"))
    return proper.snapshot(ring) | {
        "certified": certified(values),
        "cubic": list(map(str, cubic)),
        "curve": [str(ring.polys.prime), str(ring._curve_a), str(ring._curve_b)],
        "preparedX": encoded(ring.x),
        "preparedY": encoded(ring.y),
        "preparedA": encoded(ring.a),
    }


def row(parent, before):
    return dict(
        parent=parent,
        before=before,
        start=None,
        after=before,
        visited=False,
        outcome="waiting",
        value=None,
        split=None,
        splitKind=None,
        children=[],
    )


class PythonTree:
    def __init__(self, fixture, observed):
        self.fixture, self.observed = fixture, observed
        self.nodes, self.rings, self.stack = [], [], []
        self.namespace = dict(schoof._trace_on_component.__globals__)
        self.namespace.update(
            _trace_on_component=self.visit, RecordingList=loops.RecordingList
        )
        tree = ast.parse(textwrap.dedent(inspect.getsource(schoof._trace_on_component)))
        function = tree.body[0]
        handler = next(
            node for node in function.body if isinstance(node, ast.Try)
        ).handlers[0]
        assert (
            isinstance(handler.type, ast.Name)
            and handler.type.id == "_SplitTorsionComponent"
        )
        assert handler.name == "split"
        resume = copy.deepcopy(function)
        resume.name = "_resume"
        resume.args.args.append(ast.arg("split"))
        resume.body = copy.deepcopy(handler.body)
        tree.body.append(resume)
        if observed:
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.AnnAssign)
                    and isinstance(node.target, ast.Name)
                    and node.target.id == "matches"
                ):
                    node.value = ast.Call(ast.Name("RecordingList", ast.Load()), [], [])
        exec(
            compile(
                ast.fix_missing_locations(tree), "<literal retry recursion>", "exec"
            ),
            self.namespace,
        )
        self.body = self.namespace["_trace_on_component"]
        self.resume = self.namespace["_resume"]
        self.namespace["_trace_on_component"] = self.visit

    def create(self, p, a, b, raw, root, parent):
        if self.observed:
            ring, accepted = prepared.observed_constructor(p, raw, a, b, root)
            assert accepted
        else:
            ring = schoof._TorsionComponent(p, a, b, raw, root)
        index = len(self.nodes)
        self.rings.append(ring)
        self.nodes.append(row(parent, snapshot(ring)))
        ring._retry_id = index

        def child(owner, modulus, y_root=None):
            inherited = owner.y_root if owner.y_root is not None else y_root
            created = self.create(p, a, b, modulus, inherited, owner._retry_id)
            if self.observed:
                owner.trace.extend(created.trace)
            return created

        ring._child = MethodType(child, ring)
        split = whole.python_split(ring.trace if self.observed else None)

        def tracked_split(owner, value):
            children = split(owner, value)
            node = self.nodes[owner._retry_id]
            node["split"] = encoded(value)
            # This observer only classifies; it must not execute extra native
            # arithmetic on the instrumented object.
            norm = euclid.divide(
                euclid.add(
                    euclid.multiply(value[0], value[0], p),
                    euclid.negate(
                        euclid.multiply(
                            euclid.multiply(value[1], value[1], p),
                            euclid.normalize((b, a, 0, 1), p),
                            p,
                        ),
                        p,
                    ),
                    p,
                ),
                owner.polys.modulus,
                p,
            )[1]
            node["splitKind"] = (
                "normFactors"
                if norm
                else "signs"
                if children[0].y_root is not None
                else "coefficientFactors"
            )
            node["children"] = [child._retry_id for child in children]
            return children

        ring.split = MethodType(tracked_split, ring)
        return ring

    def visit(self, ring, field, ell, seed=None):
        index = ring._retry_id
        node = self.nodes[index]
        node.update(visited=True, start=snapshot(ring))
        initial = len(ring.trace) if self.observed else 0
        old_trace = (
            loops.RecordingList.trace if hasattr(loops.RecordingList, "trace") else None
        )
        if self.observed:
            loops.RecordingList.trace = ring.trace
        self.stack.append(index)
        try:
            if seed is None:
                answer = self.body(ring, field, ell)
            else:
                answer = self.resume(
                    ring, field, ell, schoof._SplitTorsionComponent(seed)
                )
            node.update(outcome="selected", value=answer)
            return answer
        except ValueError:
            node["outcome"] = "fieldRejected"
            raise
        except ArithmeticError:
            node["outcome"] = "rejected"
            raise
        finally:
            node["after"] = snapshot(ring)
            self.stack.pop()
            if self.observed:
                loops.RecordingList.trace = old_trace
                if self.stack:
                    self.rings[self.stack[-1]].trace.extend(ring.trace[initial:])

    def run(self):
        f = self.fixture
        ring = self.create(f["p"], f["a"], f["b"], f["raw"], f["root"], -1)
        if f["checks"]:
            status = checks.python_call(
                ring,
                True,
                f["field"],
                f["ell"],
                checks.python_checks(ring.trace if self.observed else None),
                lambda *_: 0,
            )
            if status["kind"] != "selected":
                self.nodes[0].update(outcome=status["kind"], after=snapshot(ring))
                return dict(
                    result=status,
                    nodes=self.nodes,
                    events=ring.trace if self.observed else [],
                )
        try:
            result = dict(
                kind="selected", value=self.visit(ring, f["field"], f["ell"], f["seed"])
            )
        except ValueError:
            result = dict(kind="fieldRejected")
        except ArithmeticError:
            result = dict(kind="rejected")
        return dict(
            result=result, nodes=self.nodes, events=ring.trace if self.observed else []
        )


def native_harness(work):
    project, config, _ = whole.native_harness(work)
    path = work / "Native.cs"
    code = path.read_text(encoding="utf8")
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    guard = source_slice(
        source,
        "    internal void VerifySquarefree()",
        "    private static bool SamePoly(",
    )
    observed = guard.replace(
        "VerifySquarefree()", "ObservedVerifySquarefree()"
    ).replace("VerifyOddTorsionYUnit()", "ObservedVerifyOddTorsionYUnit()")
    observed = observed.replace(
        "_polys.InverseMod(derivative, _modulus)", "ObservedNormInverse(derivative)"
    ).replace("_polys.InverseMod(F, _modulus)", "ObservedNormInverse(ObservedF)")
    marker = "                .Select(index => index * _modulus[index]));"
    assert observed.count(marker) == 1
    observed = observed.replace(
        marker,
        marker
        + '\nObserve.Put("D-input",_modulus);Observe.Put("D-raw",Enumerable.Range(1,_modulus.Length-1).Select(index=>index*_modulus[index]).ToArray());Observe.Put("D-value",derivative);',
    )
    retry = source_slice(
        source,
        "    private static int TraceOnComponent(",
        "    private static int TraceOnComponentWithoutSplit(",
    )
    resume = source_slice(retry, "            int[] residues =", "        }\n    }")
    retry = retry.replace(
        "private static int TraceOnComponent(TorsionRing ring",
        "internal static int RetryCore(NativeRing ring",
    )
    retry = retry.replace(
        "TraceOnComponentWithoutSplit(ring, field, ell)",
        "(Current.Observed ? ring.FullAttemptObserved(field, ell) : ring.FullAttemptPlain(field, ell))",
    )
    for old, new in (
        ("ring.Split(split.Value)", "Current.Split(ring, split.Value)"),
        ("TraceOnComponent(child, field, ell)", "Current.Visit(child, field, ell)"),
    ):
        retry = retry.replace(old, new)
        resume = resume.replace(old, new)
    resume = resume.replace("split.Value", "value")
    extra = r"""
internal static NativeRecorder Current=null!;
internal string CompleteKind=>_completeKind;
internal object FullSnapshot(bool observed)=>new{modulus=_modulus.Select(v=>v.ToString()).ToArray(),root=yRoot?.Select(v=>v.ToString()).ToArray(),cache=PlainCache.Select(v=>v.ToString()).ToArray(),ready=observed?ObservedReady:PlainReady,units=UnitCount,certified=_knownUnits.Select(v=>new[]{v.Constant.Select(x=>x.ToString()).ToArray(),v.TimesY.Select(x=>x.ToString()).ToArray()}).OrderBy(v=>JsonSerializer.Serialize(v),StringComparer.Ordinal).ToArray(),cubic=(observed?_observedF:_f)?.Select(v=>v.ToString()).ToArray(),curve=new[]{_polys.Prime.ToString(),a.ToString(),b.ToString()},preparedX=(object?)null,preparedY=(object?)null,preparedA=(object?)null};
"""
    # Other harness layers already use JsonSerializer through their own using.
    if "using System.Text.Json;" not in code:
        code = "using System.Text.Json;\n" + code
    marker = "}\ninternal static class NumberTheory{"
    assert code.count(marker) == 1
    code = code.replace(
        marker,
        guard
        + observed
        + retry
        + "internal static int ResumeCore(NativeRing ring,BigInteger field,int ell,TorsionElement value){\n"
        + resume
        + "}\n"
        + extra
        + marker,
    )
    code += r"""
internal sealed class RetryRow{
 public int parent{get;set;} public object before{get;set;}=null!;public object? start{get;set;} public object after{get;set;}=null!;
 public bool visited{get;set;} public string outcome{get;set;}="waiting";public int? value{get;set;}public object? split{get;set;} public string? splitKind{get;set;}public int[] children{get;set;}=[];
}
internal sealed class NativeRecorder(bool observed){
 internal bool Observed=>observed;internal List<RetryRow> Nodes=[];private readonly Dictionary<NativeRing,int> ids=[];
 internal int Create(NativeRing ring,int parent){int index=Nodes.Count;object snap=ring.FullSnapshot(observed);Nodes.Add(new(){parent=parent,before=snap,after=snap});ids.Add(ring,index);return index;}
 internal NativeRing[] Split(NativeRing ring,TorsionElement value){var children=observed?ring.ObservedCompleteSplit(value):ring.CompleteSplit(value);RetryRow row=Nodes[ids[ring]];row.split=new[]{value.Constant.Select(v=>v.ToString()).ToArray(),value.TimesY.Select(v=>v.ToString()).ToArray()};row.splitKind=ring.CompleteKind;row.children=children.Select(child=>Create(child,ids[ring])).ToArray();return children;}
 internal int Visit(NativeRing ring,BigInteger field,int ell,TorsionElement? seed=null){RetryRow row=Nodes[ids[ring]];row.visited=true;row.start=ring.FullSnapshot(observed);try{int value=seed is null?NativeRing.RetryCore(ring,field,ell):NativeRing.ResumeCore(ring,field,ell,seed.Value);row.outcome="selected";row.value=value;return value;}catch(ArgumentException){row.outcome="fieldRejected";throw;}catch(ArithmeticException){row.outcome="rejected";throw;}finally{row.after=ring.FullSnapshot(observed);}}
}
"""
    path.write_text(code, encoding="utf8")
    program = r"""
using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
static BigInteger[] V(JsonElement value)=>value.EnumerateArray().Select(v=>BigInteger.Parse(v.GetString()!)).ToArray();
static NativeRun Run(JsonElement f,bool observed){
 BigInteger p=BigInteger.Parse(f.GetProperty("p").GetString()!),a=BigInteger.Parse(f.GetProperty("a").GetString()!),b=BigInteger.Parse(f.GetProperty("b").GetString()!),field=BigInteger.Parse(f.GetProperty("field").GetString()!);int ell=f.GetProperty("ell").GetInt32();
 Observe.Events=[];NativeRecorder recorder=new(observed);NativeRing.Current=recorder;
 NativeRing ring=new(p,V(f.GetProperty("raw")),observed);ring.Configure(a,b);ring.SetRoot(f.GetProperty("root").ValueKind==JsonValueKind.Null?null:V(f.GetProperty("root")));recorder.Create(ring,-1);
 string? rejected=null;
 if(f.GetProperty("checks").GetBoolean()){
  try{if(observed)ring.ObservedVerifySquarefree();else ring.VerifySquarefree();}catch(ArithmeticException){rejected="squarefreeRejected";}
  if(rejected is null)try{if(observed)ring.ObservedVerifyOddTorsionYUnit();else ring.VerifyOddTorsionYUnit();}catch(ArithmeticException){rejected="cubicRejected";}
 }
 object result;
 if(rejected is not null){recorder.Nodes[0].outcome=rejected;recorder.Nodes[0].after=ring.FullSnapshot(observed);result=new{kind=rejected};}
 else try{var seed=f.GetProperty("seed");int value=recorder.Visit(ring,field,ell,seed.ValueKind==JsonValueKind.Null?null:new TorsionElement(V(seed[0]),V(seed[1])));result=new{kind="selected",value};}
 catch(ArgumentException){result=new{kind="fieldRejected"};}catch(ArithmeticException){result=new{kind="rejected"};}
 return new(result,recorder.Nodes,Observe.Events);
}
List<NativeRun> replies=[];
foreach(var fixture in data.RootElement.EnumerateArray()){
 var plain=Run(fixture,false);var observed=Run(fixture,true);
 if(JsonSerializer.Serialize(new{plain.result,plain.nodes})!=JsonSerializer.Serialize(new{observed.result,observed.nodes}))throw new Exception("retry instrumentation changed result or retained tree state");
 replies.Add(observed);
}
File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
internal sealed record NativeRun(object result,List<RetryRow> nodes,object events);
"""
    (work / "Program.cs").write_text(program, encoding="utf8")
    return project, config, sha256((code + program).encode()).hexdigest()


def capture_model(function, capture, retained, *, prefix=False):
    """Reuse the independently audited manual arithmetic, changing only
    the initial state and exposing its computed local work reports."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))

    class Retained(ast.NodeTransformer):
        def visit_Assign(self, node):
            node = self.generic_visit(node)
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Attribute):
                target = node.targets[0]
                if isinstance(target.value, ast.Name) and target.value.id == "machine":
                    if target.attr in ("h", "width"):
                        node.value = ast.Attribute(
                            ast.Name("retained", ast.Load()), target.attr, ast.Load()
                        )
                    elif prefix and target.attr == "f":
                        node.value = ast.Attribute(
                            ast.Attribute(
                                ast.Name("retained", ast.Load()), "prep", ast.Load()
                            ),
                            "f",
                            ast.Load(),
                        )
            return node

        def visit_Return(self, node):
            return ast.copy_location(
                ast.Return(
                    ast.Call(
                        ast.Name("capture", ast.Load()),
                        [node.value, ast.Call(ast.Name("locals", ast.Load()), [], [])],
                        [],
                    )
                ),
                node,
            )

    namespace = dict(function.__globals__)
    namespace.update(capture=capture, retained=retained)
    exec(
        compile(
            ast.fix_missing_locations(Retained().visit(tree)),
            "<retained manual arithmetic>",
            "exec",
        ),
        namespace,
    )
    return namespace[function.__name__]


class NodeModel:
    def __init__(self, owner, raw, root, parent):
        self.owner, self.h, self.width = owner, owner.h, owner.width
        output, total, _, _, self.prep, accepted = construction.complete_model(
            owner.f["p"], raw, owner.f["a"], owner.f["b"], root, 0, owner.csharp
        )
        assert accepted
        self.constructor = total - self.prep.work + 8
        self.initial = output
        self.stored_a = tuple(map(int, output["initial"]["curveA"]))
        self.prep.h, self.prep.width = self.h, self.width
        self.prep.trace, self.prep.work = [], 0
        self.units = []
        self.id = len(owner.nodes)
        self.record = row(parent, self.snapshot())
        owner.nodes.append(self.record)
        owner.constructed.append(self)
        self.local = 0

    def snapshot(self):
        p = self.prep
        return dict(
            modulus=list(map(str, p.m)),
            root=None if p.root is None else list(map(str, p.root)),
            cache=list(map(str, p.cache)),
            ready=p.f is not None,
            units=len(self.units),
            certified=certified(self.units),
            cubic=None if p.f is None else list(map(str, p.f)),
            curve=list(map(str, (p.p, p.a, p.b))),
            preparedX=None if self.owner.csharp else encoded((p.x, ())),
            preparedY=None
            if self.owner.csharp
            else encoded(((), (1,)) if p.root is None else (p.root, ())),
            preparedA=None if self.owner.csharp else encoded((self.stored_a, ())),
        )

    def potential(self):
        return (
            0
            if self.prep.f is not None
            else construction.miss_budget(self.h, len(self.prep.m) - 1, self.width)
        )

    def initialization(self, events, total=0):
        return (
            dict(initial=self.snapshot(), events=events),
            total,
            self.h,
            self.width,
            self.prep,
            True,
        )

    def trace(self):
        original = construction.complete_model
        original_loop = loops.LoopModel
        captured = {}
        self.prep.trace, self.prep.work = [], 0

        def initializer(*_):
            return self.initialization([])

        def loop(*args):
            model = original_loop(*args)
            model.machine.units = list(self.units)
            captured["model"] = model
            return model

        with (
            patch.object(construction, "complete_model", initializer),
            patch.object(loops, "LoopModel", loop),
        ):
            result = prepared.complete_model(
                self.owner.f["p"],
                self.prep.m,
                self.owner.f["a"],
                self.owner.f["b"],
                self.prep.root,
                self.owner.f["field"],
                self.owner.f["ell"],
                self.owner.csharp,
            )
        assert construction.complete_model is original
        machine = captured["model"].machine
        self.prep.cache, self.prep.f = machine.cache, machine.f
        self.units = list(machine.units)
        self.meta = {
            name: result[name]
            for name in ("failureStage", "earlierMatches", "pointGetterCacheChanged")
        }
        self.meta["queries"] = captured["model"].queries
        q = (
            8 * ((max(self.owner.f["field"], 0) % self.owner.f["ell"]).bit_length())
            + 6
            + max(10 * self.owner.f["ell"] - 6, 0)
        )
        assert self.meta["queries"] <= q
        return result["result"], result["events"], result["work"] - 4

    def split(self, value):
        owner = self.owner
        original = construction.complete_model
        children = []
        captured = {}
        first = True

        def initializer(p, raw, a, b, root, field, csharp):
            nonlocal first
            assert (p, a, b, csharp) == (
                owner.f["p"],
                owner.f["a"],
                owner.f["b"],
                owner.csharp,
            )
            if first:
                first = False
                return self.initialization([], charge(0, 2) + 3)
            with patch.object(construction, "complete_model", original):
                child = NodeModel(owner, raw, root, self.id)
            children.append(child)
            # The older split models remove their even-field sentinel.
            return (
                child.initial,
                child.constructor - 8 + charge(0, 2) + 3,
                self.h,
                self.width,
                child.prep,
                True,
            )

        def prefix_result(result, values):
            captured["prefix"] = values
            return result

        def whole_result(result, values):
            captured["whole"] = values
            return result

        prefix = capture_model(proper.model, prefix_result, self, prefix=True)
        full = capture_model(whole.model, whole_result, self)
        f = (
            owner.f["p"],
            self.prep.m,
            owner.f["a"],
            owner.f["b"],
            self.prep.root,
            value,
            False,
        )
        with (
            patch.object(construction, "complete_model", initializer),
            patch.object(proper, "model", prefix),
        ):
            result = full(f, owner.csharp)
        kind = result["result"]["kind"]
        assert kind in ("normFactors", "coefficientFactors", "signs"), (owner.f, kind)
        assert len(children) == 2
        prefix_values = captured["prefix"]
        cost = result["prefixWork"] + sum(child.constructor for child in children) + 4
        machine = prefix_values["machine"]
        if kind == "normFactors":
            cost += result["validationWork"]
        else:
            values = captured["whole"]
            machine = values["machine"]
            cost += values["second_work"] + 14
            if kind == "coefficientFactors":
                cost += values["validation"]
            else:
                cost += (
                    values["core_work"]
                    + (values["square_work"] if owner.csharp else 2)
                    + 6
                    + 8
                )
        self.prep.cache, self.prep.f = machine.cache, machine.f
        self.record.update(
            split=encoded(value),
            splitKind=kind,
            children=[child.id for child in children],
        )
        # Unit snapshots are preserved by every split; children start fresh.
        assert all(not child.units for child in children)
        return children, result["events"], cost


@cache
def budgets(p, h, width, field, ell):
    """The exact numeric prices of SchoofRetryUniformBudget, evaluated only
    on degree/host templates. Templates never enter the native algorithm."""
    shapes = {}
    for host in (False, True):
        for d in range(1, width + 1):
            model = loops.LoopModel(p, (0,) * d + (1,), 0, 0, host)
            model.machine.h, model.machine.width = h, width
            q = 8 * ((max(field, 0) % ell).bit_length()) + 6 + max(10 * ell - 6, 0)
            add, _ = model.arithmetic_budget("add")
            scan, _ = model.bound("scan", ell)
            scale, _ = model.bound("scale", max(field, 0) % ell)
            remainder = (abs(field).bit_length() + ell.bit_length() + 1) ** 2 + 6
            body = remainder + (scale + (add + (24 + scan + 1) + 1) + 1) + 1
            read = (
                2 * construction.reduce_budget(h, d, width)
                + 20
                + construction.entry_budget(h, d, width, abs(field).bit_length())
                + body
                + 11
            )
            equal = primitive.equality_budget(h, width)
            qb = (
                equal
                + q * (equal + 1)
                + 1
                + primitive.norm_budget(h, d, width)
                + primitive.inverse_budget(h, d)
                + 2 * width
                + 12
            )
            map_bound = width * ((2 * h + 1) ** 2 + (3 * h + 1) ** 2 + 4) + 1
            normalization = (
                construction.inverse_budget(h)
                + (2 * h + 1) ** 2
                + (construction.budgets(h, width)[0] if host else map_bound)
                + width
                + 6
            )
            initial = construction.initialization_budget(host, h, d, width) + (
                construction.miss_budget(h, d, width) if host else 0
            )
            mul, _, _, div, compare = euclid.budgets(h, d + 1)
            gcd = (d + 1) * (div + 2) + euclid.inverse_budget(h) + mul + 8
            prefix = primitive.norm_budget(h, d, width) + gcd + 2 * compare + 12
            coefficient = gcd + 2 * compare + 16
            factor = 2 * div + mul + compare + 2 * (2 * h + 1) ** 2 + 32
            selected = (
                primitive.inverse_budget(h, d)
                + 2 * primitive.neg_budget(h, width)
                + primitive.pair.mul_budget(h, d, width)
                + euclid.budgets(h, width)[4]
                + 12
            )
            square = (
                primitive.pair.mul_budget(h, d, width)
                + euclid.budgets(h, width)[4]
                + 10
            )
            signs = selected + square + 6
            check = (
                d
                * (
                    (d.bit_length() + h + 1) ** 2
                    + (d.bit_length() + 2 * h + 1) ** 2
                    + 7
                )
                + 10
                + 2 * primitive.inverse_budget(h, d)
                + 18
            )
            shapes[host, d] = dict(
                constructor=normalization + initial + 8,
                fresh=read + q * qb,
                split=prefix + coefficient + factor + signs + 26,
                checks=check,
            )
    constructor = max(value["constructor"] for value in shapes.values())
    control = 2 * ell.bit_length() + 16
    for value in shapes.values():
        value["split"] += 2 * constructor
        value["parent"] = value["fresh"] + value["split"] + control
    return shapes, max(value["parent"] for value in shapes.values())


class ManualTree:
    def __init__(self, f, csharp):
        self.f, self.csharp = f, csharp
        self.h = max(
            f["p"].bit_length(),
            abs(f["a"]).bit_length(),
            abs(f["b"]).bit_length(),
            *(abs(v).bit_length() for v in f["raw"] + (f["root"] or ())),
        )
        self.width = max(4, len(f["raw"]), len(f["root"] or ()))
        self.nodes, self.states, self.events, self.constructed = [], [], [], []
        self.work = 0
        self.prices, self.uniform = budgets(
            f["p"], self.h, self.width, f["field"], f["ell"]
        )

    def visit(self, node, seed=None, first_cost=0):
        self.states.append(node)
        node.record.update(visited=True, start=node.snapshot())
        if seed is None:
            result, events, cost = node.trace()
            self.events += events
        else:
            result, cost = dict(kind="split", value=seed), 0
        if node.id == 0 and self.f["checks"] and seed is None:
            cost += 2 if result["kind"] == "split" else 10
        cost += first_cost
        if result["kind"] != "split":
            self.work += cost + 6
            node.local = cost + 6
            node.record.update(
                outcome=result["kind"], value=result.get("value"), after=node.snapshot()
            )
            return result.get("value")
        value = tuple(tuple(v) for v in result["value"])
        children, events, split_cost = node.split(value)
        self.events += events
        self.work += cost + split_cost
        degree = len(node.prep.m) - 1
        weight = degree * (2 if node.prep.root is None else 1)
        child_weights = [
            (len(child.prep.m) - 1) * (2 if child.prep.root is None else 1)
            for child in children
        ]
        assert sum(child_weights) == weight
        assert all(
            2 * (len(child.prep.m) - 1) + int(child.prep.root is None)
            < 2 * degree + int(node.prep.root is None)
            for child in children
        )
        left = self.visit(children[0])
        if left is None:
            answer, fee = None, 2
        else:
            right = self.visit(children[1])
            answer = left if left == right else None
            fee = 4 if right is None else left.bit_length() + right.bit_length() + 8
        self.work += fee
        node.local = cost + split_cost + fee
        node.record.update(
            outcome="selected" if answer is not None else "rejected",
            value=answer,
            after=node.snapshot(),
        )
        return answer

    def run(self):
        f = self.f
        root = NodeModel(self, f["raw"], f["root"], -1)
        self.work = root.constructor
        self.events += root.initial["events"]
        check_cost = 0
        status = "accepted"
        if f["checks"]:
            checked = checks.checks_model(root.prep, True)
            status, check_cost = checked["status"], checked["work"]
            self.events += root.prep.trace
        if status != "accepted":
            root.record.update(outcome=status, after=root.snapshot())
            self.work += check_cost + 9
            result = dict(kind=status)
        else:
            answer = self.visit(root, f["seed"], check_cost)
            result = dict(kind=root.record["outcome"])
            if answer is not None:
                result["value"] = answer
        degree = len(root.prep.m) - 1
        weight = degree * (2 if root.prep.root is None else 1)
        price = self.prices[self.csharp, degree]
        first = price["parent"] + (price["checks"] + 10 if f["checks"] else 0)
        retained = sum(
            0
            if node["after"]["ready"]
            else construction.miss_budget(
                self.h, len(node["after"]["modulus"]) - 1, self.width
            )
            for node in self.nodes
        )
        bound = price["constructor"] + first + (2 * weight - 2) * self.uniform
        for node in self.constructed:
            d = len(node.prep.m) - 1
            initial_potential = (
                0
                if node.record["before"]["ready"]
                else construction.miss_budget(self.h, d, self.width)
            )
            assert (
                node.constructor + initial_potential
                <= self.prices[self.csharp, d]["constructor"]
            )
        for node in self.states:
            d = len(node.prep.m) - 1
            local_price = self.prices[self.csharp, d]["parent"]
            if node.id == 0 and f["checks"]:
                local_price += self.prices[self.csharp, d]["checks"] + 10
            initial_potential = (
                0
                if node.record["before"]["ready"]
                else construction.miss_budget(self.h, d, self.width)
            )
            child_potential = sum(
                0
                if self.nodes[i]["before"]["ready"]
                else construction.miss_budget(
                    self.h, len(self.nodes[i]["before"]["modulus"]) - 1, self.width
                )
                for i in node.record["children"]
            )
            assert (
                node.local + node.potential() + child_potential
                <= local_price + initial_potential
            ), (f, self.csharp, node.id)
        assert len(self.nodes) <= 2 * weight - 1
        assert self.work + retained <= bound, (
            f,
            self.csharp,
            self.work,
            retained,
            bound,
        )
        return dict(
            result=result,
            nodes=self.nodes,
            events=self.events,
            work=self.work,
            retained=retained,
            bound=bound,
        )


def fixture(
    p, raw, a, b, ell, *, root=None, field=None, seed=None, checked=True, label="trace"
):
    return dict(
        p=p,
        raw=tuple(raw),
        a=a,
        b=b,
        root=root,
        field=p if field is None else field,
        ell=ell,
        seed=seed,
        checks=checked,
        label=label,
    )


def cases():
    for p in (5, 7, 11, 17, 31):
        for a, b in ((0, 1), (2, 3), (-2, 5)):
            if (4 * a**3 + 27 * b * b) % p == 0:
                continue
            for ell in (3, 5, 7):
                if p != ell:
                    yield fixture(
                        p, schoof.division_polynomial(ell, a, b, p), a, b, ell
                    )
    for p in (5, 17):
        yield fixture(p, (0, 1), 0, 1, 3, seed=((p - 1,), (1,)), label="sign-resume")
    m = (0, 4, 1)
    yield fixture(5, m, 0, 1, 3, seed=((0, 1), ()), label="factor-resume")
    yield fixture(5, m, 0, 1, 3, seed=((1, 4), (4, 1)), label="coefficient-resume")
    for root in (5, 8):
        p = 11
        a = -2
        b = 5
        ell = 5
        yield fixture(
            p,
            schoof.division_polynomial(ell, a, b, p),
            a,
            b,
            ell,
            seed=(((-root) % p, 1), ()),
            label="repeated-resume",
        )
    yield fixture(17, (0, 16, 1), 0, 1, 3, seed=((0, 1), ()), label="right-stop-resume")
    yield fixture(7, (1, 1, 1), 2, 3, 5, seed=((5, 1), ()), label="disagreement-resume")
    # Both components have a nonzero cubic, and their distinct point
    # orders permit an earlier match before a later equality requests a
    # proper split. The index is a work-domain test, not an etale torsion
    # correctness fixture (it equals the field characteristic).
    yield fixture(17, (17, -3, 3), 0, 1, 17, label="matched-prefix-trace")
    for p in (17, 257):
        for raw, ell in (((p, 6, -3), 5), ((p, -3, -3), p)):
            yield fixture(p, raw, 0, 1, ell, label="stopped-trace")
        for field in (-1, 0, 2):
            yield fixture(p, (0, 1), 0, 1, 3, field=field, label="field-rejection")
        for raw in ((0, 0, 1), (0, 1)):
            yield fixture(p, raw, 0, 0, 3, label="precheck-rejection")
    p = 257
    for d in (95, 96, 97):
        raw = tuple(-3 * (i * i + 3 * i + 5) + p * (-1) ** i for i in range(d)) + (-3,)
        yield fixture(p, raw, -p + 3, 2 * p - 4, 3, label="dispatch-trace")
    for extra in (8, 100):
        p = 17
        m = (2, 14, 1)
        root = euclid.add((1, 1), (0,) * extra + m, p)
        yield fixture(
            p, m, -2, 5, 5, root=root, seed=((-1 % p, 1), ()), label="long-root-resume"
        )


def native_fixture(f):
    return (
        f
        | {key: str(f[key]) for key in ("p", "a", "b", "field")}
        | {
            "raw": list(map(str, f["raw"])),
            "root": None if f["root"] is None else list(map(str, f["root"])),
            "seed": None if f["seed"] is None else encoded(f["seed"]),
        }
    )


def compare(expected, actual, f, host):
    assert expected["result"] == actual["result"], (
        host,
        f,
        expected["result"],
        actual["result"],
    )
    assert expected["nodes"] == actual["nodes"], (
        host,
        f,
        "tree/state mismatch",
        expected["nodes"],
        actual["nodes"],
    )
    for index, (left, right) in enumerate(
        zip(expected["events"], actual["events"], strict=False)
    ):
        assert left == right, (host, f, index, left, right)
    assert len(expected["events"]) == len(actual["events"]), (
        host,
        f,
        len(expected["events"]),
        len(actual["events"]),
    )


@cache
def brute_trace(p, a, b):
    count = 1 + sum(
        (y * y - x * x * x - a * x - b) % p == 0 for x in range(p) for y in range(p)
    )
    return p + 1 - count


def geometric_domain(f):
    p, ell = f["p"], f["ell"]
    if f["field"] != p or ell == p or not all(ell % d for d in range(2, ell)):
        return False
    m = euclid.normalize(f["raw"], p)
    cubic = euclid.normalize((f["b"], f["a"], 0, 1), p)
    derivative = euclid.normalize(tuple(i * v for i, v in enumerate(m) if i), p)
    if euclid.gcd(m, derivative, p) != (1,) or euclid.gcd(m, cubic, p) != (1,):
        return False
    if (4 * f["a"] ** 3 + 27 * f["b"] ** 2) % p == 0:
        return False
    if euclid.divide(schoof.division_polynomial(ell, f["a"], f["b"], p), m, p)[1]:
        return False
    return (
        f["root"] is None
        or not euclid.divide(
            euclid.add(
                euclid.multiply(f["root"], f["root"], p), euclid.negate(cubic, p), p
            ),
            m,
            p,
        )[1]
    )


def validate_seed(f):
    if f["seed"] is None:
        return
    p = f["p"]
    m = euclid.normalize(f["raw"], p)
    c, y = f["seed"]
    assert (c, y) != ((), ())
    assert all(tuple(v) == euclid.normalize(v, p) and len(v) < len(m) for v in (c, y))
    assert f["root"] is None or not y
    cubic = euclid.normalize((f["b"], f["a"], 0, 1), p)
    norm = euclid.add(
        euclid.multiply(c, c, p),
        euclid.negate(euclid.multiply(euclid.multiply(y, y, p), cubic, p), p),
        p,
    )
    assert euclid.gcd(norm, m, p) != (1,)


def statistics(f, model, actual):
    nodes = actual["nodes"]
    events = Counter(event["kind"] for event in actual["events"])
    assert events["scalar-inverse-input"] == len(nodes), (
        "a constructor was repeated or omitted"
    )
    assert events["constructor-output"] == len(nodes)
    assert events["D-input"] == int(f["checks"]), (
        "global prechecks were repeated or omitted"
    )
    assert all(
        n["before"]["units"] == 0 and not n["before"]["certified"] for n in nodes
    )
    split_kinds = Counter(n["splitKind"] for n in nodes if n["splitKind"])
    depths = []
    for index, node in enumerate(nodes):
        assert node["parent"] < index
        depths.append(0 if node["parent"] < 0 else depths[node["parent"]] + 1)
        for snap in (node["before"], node["after"]):
            assert snap["ready"] == (snap["cubic"] is not None)
            assert snap["units"] == len(snap["certified"])
    matches_before_split = sum(
        getattr(node, "meta", {}).get("earlierMatches", 0) > 0
        and bool(node.record["splitKind"])
        for node in model.states
    )
    query_count = sum(
        getattr(node, "meta", {}).get("queries", 0) for node in model.states
    )
    assert query_count == events["Q-zero"]
    waiting = sum(not node["visited"] for node in nodes if node["parent"] >= 0)
    stopped_right = disagreed = 0
    for node in nodes:
        if not node["children"]:
            continue
        left, right = (nodes[i] for i in node["children"])
        stopped_right += (
            left["outcome"] == "selected"
            and right["visited"]
            and right["outcome"] != "selected"
        )
        disagreed += (
            left["outcome"] == right["outcome"] == "selected"
            and left["value"] != right["value"]
        )
    geometric = geometric_domain(f)
    if geometric:
        assert actual["result"] == dict(
            kind="selected", value=brute_trace(f["p"], f["a"], f["b"]) % f["ell"]
        )
    return dict(
        entry="sourceTrace" if f["seed"] is None else "explicitNonunitContinuation",
        label=f["label"],
        p=str(f["p"]),
        a=str(f["a"]),
        b=str(f["b"]),
        ell=f["ell"],
        degree=len(f["raw"]) - 1,
        geometricDomain=geometric,
        result=actual["result"],
        created=len(nodes),
        visited=sum(n["visited"] for n in nodes),
        waiting=waiting,
        rightStops=stopped_right,
        disagreements=disagreed,
        depth=max(depths),
        splitKinds=dict(split_kinds),
        splits=sum(split_kinds.values()),
        matchesBeforeSplit=matches_before_split,
        queries=query_count,
        cacheHits=sum(
            e["kind"] == "Q-hit" and e["values"][0] == "1" for e in actual["events"]
        ),
        maximumCachePrecision=max(len(n["after"]["cache"]) for n in nodes),
        maximumStoredRootWidth=max(len(n["before"]["root"] or ()) for n in nodes),
        globalWidth=model.width,
        localCostChecks=len(model.states),
        constructorCostChecks=len(model.constructed),
        work=model.work,
        retained=model.result["retained"],
        bound=model.result["bound"],
        arithmeticEvents=len(actual["events"]),
        eventSha256=sha256(
            json.dumps(actual["events"], separators=(",", ":")).encode()
        ).hexdigest(),
        treeSha256=sha256(
            json.dumps(nodes, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
    )


def coverage(rows):
    kinds = Counter()
    for row in rows:
        kinds.update(row["splitKinds"])
    return dict(
        calls=len(rows),
        sourceTraceCalls=sum(r["entry"] == "sourceTrace" for r in rows),
        continuationCalls=sum(
            r["entry"] == "explicitNonunitContinuation" for r in rows
        ),
        geometricResults=sum(r["geometricDomain"] for r in rows),
        resultKinds=dict(Counter(r["result"]["kind"] for r in rows)),
        splitKinds=dict(kinds),
        naturalSplitKinds=dict(
            sum(
                (Counter(r["splitKinds"]) for r in rows if r["entry"] == "sourceTrace"),
                Counter(),
            )
        ),
        repeatedTrees=sum(r["splits"] >= 2 for r in rows),
        maximumDepth=max(r["depth"] for r in rows),
        waitingSiblings=sum(r["waiting"] for r in rows),
        rightStops=sum(r["rightStops"] for r in rows),
        disagreements=sum(r["disagreements"] for r in rows),
        matchesBeforeSplit=sum(r["matchesBeforeSplit"] for r in rows),
        constructorChecks=sum(r["constructorCostChecks"] for r in rows),
        localCostChecks=sum(r["localCostChecks"] for r in rows),
        cacheHits=sum(r["cacheHits"] for r in rows),
        maximumCachePrecision=max(r["maximumCachePrecision"] for r in rows),
        maximumStoredRootWidth=max(r["maximumStoredRootWidth"] for r in rows),
        arithmeticEvents=sum(r["arithmeticEvents"] for r in rows),
    )


def publish_receipt(destination, record):
    """Keep unchanged evidence byte-stable across routine verification runs."""
    if destination.exists():
        previous = json.loads(destination.read_text(encoding="utf8"))
        previous_data = {
            key: value for key, value in previous.items() if key != "recordedAtUtc"
        }
        current_data = {
            key: value for key, value in record.items() if key != "recordedAtUtc"
        }
        if previous_data == current_data:
            return True
    temporary = destination.with_suffix(".json.tmp")
    temporary.write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    temporary.replace(destination)
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int)
    parser.add_argument("--python-only", action="store_true")
    parser.add_argument("--label", action="append")
    args = parser.parse_args()
    fixtures = [f for f in cases() if not args.label or f["label"] in args.label][
        : args.limit
    ]
    work = ROOT / "outputs/research/schoof-retry-work"
    work.mkdir(parents=True, exist_ok=True)
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    native = []
    if not args.python_only:
        project, config, native_hash = native_harness(work)
        matrix, replies = work / "cases.json", work / "replies.json"
        matrix.write_text(
            json.dumps([native_fixture(f) for f in fixtures]), encoding="utf8"
        )
        command(
            "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
        )
        command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
        command(
            "dotnet", work / "bin/Debug/net10.0/NewtonCacheWork.dll", matrix, replies
        )
        native = json.loads(replies.read_text(encoding="utf8"))
    rows = {host: [] for host in ("python", "csharp")}
    for index, f in enumerate(fixtures):
        print(
            f"Checking {index + 1}/{len(fixtures)} {f['label']} p={f['p']} degree={len(f['raw']) - 1}",
            flush=True,
        )
        validate_seed(f)
        plain = PythonTree(f, False).run()
        with branch.literal_observation():
            observed = PythonTree(f, True).run()
        assert (
            plain["result"] == observed["result"]
            and plain["nodes"] == observed["nodes"]
        ), (f, plain["result"], observed["result"])
        model = ManualTree(f, False)
        model.result = model.run()
        compare(model.result, observed, f, "python")
        rows["python"].append(statistics(f, model, observed))
        if native:
            model = ManualTree(f, True)
            model.result = model.run()
            compare(model.result, native[index], f, "csharp")
            rows["csharp"].append(statistics(f, model, native[index]))
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == pin
        for name, pin in pins.items()
    )
    summary = {host: coverage(values) for host, values in rows.items() if values}
    receipt_unchanged = False
    if not args.limit and not args.label and not args.python_only:
        for host, value in summary.items():
            assert value["calls"] == len(list(cases())) == 62
            assert set(value["splitKinds"]) == {
                "normFactors",
                "coefficientFactors",
                "signs",
            }
            assert value["repeatedTrees"] >= 2 and value["maximumDepth"] >= 2
            assert (
                value["waitingSiblings"]
                and value["rightStops"]
                and value["disagreements"]
            )
            assert value["matchesBeforeSplit"] and value["cacheHits"]
            assert value["geometricResults"] >= 34
            if host == "csharp":
                assert (
                    value["maximumCachePrecision"] > 1
                    and value["maximumStoredRootWidth"] >= 100
                )
            dispatch = {
                r["degree"]: r for r in rows[host] if r["label"] == "dispatch-trace"
            }
            assert set(dispatch) == {95, 96, 97}
            assert dispatch[95]["maximumCachePrecision"] == 1
            assert (
                dispatch[96]["maximumCachePrecision"] > 1
                and dispatch[97]["maximumCachePrecision"] > 1
            )
        record = dict(
            recordedAtUtc=datetime.now(UTC).isoformat(),
            passed=True,
            pureMathematicsOnly=True,
            callsPerLanguage=len(fixtures),
            sourceSha256=pins,
            nativeSourceSha256=native_hash,
            matrixSha256=sha256(matrix.read_bytes()).hexdigest(),
            nativeRepliesSha256=sha256(replies.read_bytes()).hexdigest(),
            coverage=summary,
            fixtures=rows,
            completeNativeRetryCheck=True,
            fullCounterCost=False,
            fullSEACost=False,
            entryDistinction="Source-trace entries run the literal recursion. Explicit-nonunit continuations run the literal catch-body on separately validated reduced nonunits; their coordinates are not claimed as natural trace failures. Factors, roots and children are computed by the original source in both cases.",
            stateScope="Every constructed occurrence, including waiting siblings, has exact before/start/after modulus, raw/stored ordinate, reciprocal cache, cubic slot/value and certified-unit contents. Python eager point/curve values and immutable curve inputs are checked. CSharp computed getters remain lazy and are checked by their arithmetic events rather than forced by snapshots.",
            workScope="Reused independent manual polynomial, point, scan and split reports start from actual retained state. Every local action and constructor satisfies the derived numeric envelope, all created/visited nodes satisfy the degree/sign bound, and total reached work plus every final/waiting/abandoned potential satisfies the once-only raw-entry bound. Global derivative checks and each constructor occur once. Prices are mathematical bit/control work, not compiler or wall-clock costs.",
            scope="Complete source-order deterministic mathematical retry composition, both hosts, original/instrumented equality and every arithmetic event/state checked against manual reports. Includes repeated splits, all three split branches, both ordinate signs, waiting siblings, stopped right branches, disagreeing answers, earlier matches before failure, fresh child unit caches, long inherited roots and degree-95/96/97 dispatch. Geometric finite-field cases additionally match independently enumerated curve cardinalities. The full A6d.2c retry gate is closed for the documented domain. Whole classical/SEA counter composition and parameter/asymptotic bounds remain open; no protocol or cryptographic distribution claim.",
        )
        receipt_unchanged = publish_receipt(
            ROOT / "docs/benchmarks/schoof-retry-work-checks.json", record
        )
    print(
        json.dumps(
            dict(
                fixtures=len(fixtures),
                coverage=summary,
                native=len(native),
                receiptUnchanged=receipt_unchanged,
            )
        )
    )


if __name__ == "__main__":
    entrypoint(main)
