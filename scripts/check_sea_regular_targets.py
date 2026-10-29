"""Source-pinned schedules and numerical traces of regular eta arithmetic."""

from __future__ import annotations

import argparse
import ast
import copy
import dataclasses
import json
import random
import re
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch

import check_sea_target_programs as build
from _common import ROOT, entrypoint
from check_sea_elkies_partials import block

from Python.Set8 import sea_regular
from Python.Set8.eta_modular import eta_modular_relation
from Python.Set8.sea_proposal import field_arithmetic

WORK = ROOT / "outputs/research/sea-regular-targets"
MODULES = (
    "SEARegularTargetProgram",
    "SEARegularScalarInstance",
    "SEARegularJetInstance",
    "SEARegularTargetWork",
    "SEARegularTargetSemantics",
    "SEARegularDualCalculus",
    "SEARegularTargetAlgebra",
    "SEARegularTargetDerivative",
    "SEARegularTargetPaper",
    "SEARegularTargetInputs",
)
COUNTS = dict(difference=14, fourth=73, prepare=37, finish=34)
OUTPUTS = dict(
    difference=[15], fourth=[74], prepare=[7, 19, 33, 38, 39], finish=[26, 33, 38]
)
START = dict(difference=2, fourth=2, prepare=3, finish=5)


class Rejected(Exception):
    pass


def source_tree():
    tree = ast.parse((ROOT / "Python/Set8/sea_regular.py").read_text(encoding="utf8"))
    functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    body = functions["regular_proposal"].body
    begin = next(
        i
        for i, n in enumerate(body)
        if isinstance(n, ast.Assign)
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == "q"
    )
    boundary = next(
        i
        for i, n in enumerate(body)
        if isinstance(n, ast.Assign)
        and isinstance(n.targets[0], ast.Tuple)
        and n.targets[0].elts[0].id == "four"
    )
    return functions, body, begin, boundary


class ObserveGuard(ast.NodeTransformer):
    def visit_If(self, node):
        if (
            isinstance(node.test, ast.UnaryOp)
            and isinstance(node.test.op, ast.Not)
            and isinstance(node.test.operand, ast.Name)
            and node.test.operand.id == "q"
        ):
            node.test = ast.Call(
                ast.Name("guard_is_zero", ast.Load()), [ast.Name("q", ast.Load())], []
            )
        return node


def extracted_python(route, ops, request):
    if route in ("difference", "fourth"):
        return (
            [sea_regular._difference(ops, request["s"], 0, 1)]
            if route == "difference"
            else [sea_regular._fourth(ops, request["ell"], request["s"], 0, 1)]
        )
    _, body, begin, boundary = source_tree()
    args = (
        "ops,ell,s,a,b,g,p" if route == "prepare" else "ops,ell,s,q,j,h,four,four_dot,p"
    )
    function = ast.parse(
        f"def observed({args}):\n"
        " c,mul,div,power=ops.constant,ops.mul,ops.div,ops.power\n"
    ).body[0]
    if route == "prepare":
        function.body += copy.deepcopy(body[begin:boundary])
        function.body += ast.parse("j_dot=ops.neg(j)\nreturn q,j,h,g_dot,j_dot").body
    else:
        function.body += copy.deepcopy(body[boundary + 1 :])
    function = ObserveGuard().visit(function)
    namespace = vars(sea_regular) | {
        "guard_is_zero": lambda q: (ops.guard(q), False)[1],
        "inverse": lambda q, _p: ops.inverse(q),
    }
    exec(
        compile(
            ast.fix_missing_locations(ast.Module([function], [])),
            "<actual-regular-source>",
            "exec",
        ),
        namespace,
    )
    initial = list(range(START[route]))
    return list(namespace["observed"](ops, request["ell"], request["s"], *initial, 101))


def python_schedule(request):
    events = []
    route = request["route"]

    def emit(*step):
        events.append(list(step))
        if request["fail"] == len(events):
            raise Rejected
        return START[route] + len(events) - 1

    ops = SimpleNamespace(
        constant=lambda n: emit("constant", str(n)),
        neg=lambda a: emit("neg", a),
        inverse=lambda a: emit("inverse", a),
        guard=lambda a: emit("guard", a),
        power=lambda a, n: emit("power", a, n),
        partial=lambda a, b, dx, dy: emit("partial", a, b, dx, dy),
        **{
            name: (lambda a, b, name=name: emit(name, a, b))
            for name in ("add", "sub", "mul", "div")
        },
    )
    try:
        outputs = extracted_python(route, ops, request)
    except Rejected:
        outputs = None
    return dict(events=events, outputs=outputs)


def instructions(route, request):
    text = (ROOT / "lean/SEARegularTargetProgram.lean").read_text(encoding="utf8")
    body = text.split(f"def {route}Code ", 1)[1].split("\n]\n", 1)[0]

    def payload(text):
        text = text.replace("(", "").replace(")", "").replace(" : Int", "").strip()
        if text in ("ell", "s"):
            return request[text]
        if text in ("-ell", "-s"):
            return -request[text[1:]]
        return int(text)

    code = []
    for line in body.splitlines()[1:]:
        term = line.split("--", 1)[0].strip().rstrip(",")
        if term.startswith(".constant"):
            step = ["constant", str(payload(term.removeprefix(".constant ")))]
        elif term.startswith(".unary (.power"):
            match = re.fullmatch(r"[.]unary [(][.]power ([0-9]+)[)] ([0-9]+)", term)
            assert match, term
            step = ["power", int(match[2]), int(match[1])]
        elif term.startswith(".unary"):
            _, operation, source = term.split()
            step = [operation[1:], int(source)]
        elif term.startswith(".binary (.partialDerivative"):
            dx, dy, a, b = map(int, re.findall(r"[0-9]+", term))
            step = ["partial", a, b, dx, dy]
        elif term.startswith(".binary"):
            _, operation, a, b = term.split()
            step = [operation[1:], int(a), int(b)]
        else:
            continue
        code.append(step)
    assert len(code) == COUNTS[route]
    for index, step in enumerate(code, START[route]):
        references = (
            []
            if step[0] == "constant"
            else step[1:3]
            if step[0] in ("add", "sub", "mul", "div", "partial")
            else step[1:2]
        )
        assert all(reference < index for reference in references)
    return code


def expected_schedule(request):
    code = instructions(request["route"], request)
    if request["fail"]:
        return dict(events=code[: request["fail"]], outputs=None)
    return dict(events=code, outputs=OUTPUTS[request["route"]])


def encode(value):
    return [str(x) for x in value] if isinstance(value, tuple) else str(value)


class ScalarModel:
    def __init__(self, request):
        self.p = request["p"]
        self.coefficients = request["coefficients"]
        self.events = []
        self.partial_checks = 0

    def call(self, name, args, function):
        operands = [str(args[0]), args[1]] if name == "power" else list(map(str, args))
        try:
            value = function()
        except (ValueError, ZeroDivisionError, Rejected):
            self.events.append([name, *operands, None])
            raise Rejected from None
        self.events.append([name, *operands, str(value)])
        return value

    def constant(self, n):
        return self.call("constant", (n,), lambda: n % self.p)

    def add(self, a, b):
        return self.call("add", (a, b), lambda: (a + b) % self.p)

    def sub(self, a, b):
        return self.call("sub", (a, b), lambda: (a - b) % self.p)

    def mul(self, a, b):
        return self.call("mul", (a, b), lambda: a * b % self.p)

    def neg(self, a):
        return self.call("neg", (a,), lambda: -a % self.p)

    def power(self, a, n):
        return self.call("power", (a, n), lambda: pow(a, n, self.p))

    def inverse_value(self, a):
        if self.p <= 1:
            raise Rejected
        return pow(a, -1, self.p)

    def inverse(self, a):
        return self.call("inverse", (a,), lambda: self.inverse_value(a))

    def div(self, a, b):
        return self.call("div", (a, b), lambda: a * self.inverse_value(b) % self.p)

    def guard(self, a):
        def check():
            if not a:
                raise Rejected
            return a

        return self.call("guard", (a,), check)

    def partial(self, x, y, dx, dy):
        return partial_model(self, self.coefficients, x, y, dx, dy)


class JetModel:
    def __init__(self, scalar):
        self.scalar = scalar
        self.coefficients = scalar.coefficients

    def constant(self, n):
        return self.scalar.constant(n), self.scalar.constant(0)

    def add(self, a, b):
        return self.scalar.add(a[0], b[0]), self.scalar.add(a[1], b[1])

    def sub(self, a, b):
        return self.scalar.sub(a[0], b[0]), self.scalar.sub(a[1], b[1])

    def mul(self, a, b):
        s = self.scalar
        return s.mul(a[0], b[0]), s.add(s.mul(a[1], b[0]), s.mul(a[0], b[1]))

    def div(self, a, b):
        s = self.scalar
        value = s.div(a[0], b[0])
        return value, s.div(s.sub(a[1], s.mul(value, b[1])), b[0])

    def neg(self, a):
        return self.scalar.neg(a[0]), self.scalar.neg(a[1])

    def power(self, a, n):
        s = self.scalar
        return s.power(a[0], n), s.mul(
            s.mul(s.constant(n), s.power(a[0], n - 1)), a[1]
        ) if n else s.constant(0)

    def partial(self, x, y, dx, dy):
        return partial_model(self, self.coefficients, x, y, dx, dy)


def partial_model(ops, matrix, x, y, dx, dy):
    result = ops.constant(0)
    for i, row in enumerate(matrix):
        if i < dx:
            continue
        for j, coefficient in enumerate(row):
            if j < dy or not coefficient:
                continue
            for k in range(dx):
                coefficient *= i - k
            for k in range(dy):
                coefficient *= j - k
            term = ops.mul(ops.power(x, i - dx), ops.power(y, j - dy))
            result = ops.add(result, ops.mul(ops.constant(coefficient), term))
    scalar = ops.scalar if isinstance(ops, JetModel) else ops
    assert result == derivative_reference(matrix, scalar.p, x, y, dx, dy)
    scalar.partial_checks += 1
    return result


def derivative_reference(matrix, p, x, y, dx, dy):
    rows = [list(row) for row in matrix]
    for _ in range(dx):
        rows = [[i * c for c in row] for i, row in enumerate(rows)][1:]
    for _ in range(dy):
        rows = [[j * c for j, c in enumerate(row)][1:] for row in rows]
    jet = isinstance(x, tuple)
    xv, xd = x if jet else (x, 0)
    yv, yd = y if jet else (y, 0)
    value = tangent = 0
    for i, row in enumerate(rows):
        for j, coefficient in enumerate(row):
            value += coefficient * pow(xv, i, p) * pow(yv, j, p)
            if i:
                tangent += coefficient * i * pow(xv, i - 1, p) * xd * pow(yv, j, p)
            if j:
                tangent += coefficient * pow(xv, i, p) * j * pow(yv, j - 1, p) * yd
    return (value % p, tangent % p) if jet else value % p


def execute(route, request, ops, values):
    env = dict(enumerate(values))
    for index, step in enumerate(instructions(route, request), START[route]):
        name, *args = step
        if name == "constant":
            value = ops.constant(int(args[0]))
        elif name == "power":
            value = ops.power(env[args[0]], args[1])
        elif name == "partial":
            value = ops.partial(env[args[0]], env[args[1]], args[2], args[3])
        else:
            value = getattr(ops, name)(*[env[i] for i in args])
        env[index] = value
    return [env[i] for i in OUTPUTS[route]]


def numeric_model(request, csharp):
    ops = ScalarModel(request)
    try:
        a, b, g = [
            ops.constant(request[n]) if csharp else request[n] % request["p"]
            for n in ("a", "b", "g")
        ]
        q, j, h, gd, jd = execute("prepare", request, ops, (a, b, g))
        (four,) = execute("fourth", request, JetModel(ops), ((g, gd), (j, jd)))
        output = execute("finish", request, ops, (q, j, h, four[0], four[1]))
    except Rejected:
        output = None
    return dict(
        events=ops.events, outputs=None if output is None else list(map(str, output))
    ), ops.partial_checks


def python_numeric(request):
    relation = SimpleNamespace(
        ell=request["ell"],
        s=request["s"],
        coefficients=tuple(map(tuple, request["coefficients"])),
    )
    raw = field_arithmetic(relation, request["p"])
    events = []

    def observed(name, function):
        def call(*args):
            operands = (
                [str(args[0]), args[1]] if name == "power" else list(map(str, args))
            )
            try:
                answer = function(*args)
            except (ValueError, ZeroDivisionError):
                events.append([name, *operands, None])
                raise
            events.append([name, *operands, str(answer)])
            return answer

        return call

    ops = dataclasses.replace(
        raw,
        **{
            name: observed(name, getattr(raw, name))
            for name in ("constant", "add", "sub", "mul", "div", "neg", "power")
        },
    )

    def guard_is_zero(value):
        events.append(["guard", str(value), str(value) if value else None])
        return not value

    functions, _, _, _ = source_tree()
    function = ObserveGuard().visit(copy.deepcopy(functions["regular_proposal"]))
    namespace = vars(sea_regular) | {
        "field_arithmetic": lambda _r, _p: ops,
        "inverse": observed("inverse", sea_regular.inverse),
        "guard_is_zero": guard_is_zero,
    }
    # The standalone inverse's modulus is static, unlike a scalar operand.
    inverse = observed(
        "inverse", lambda value: sea_regular.inverse(value, request["p"])
    )
    namespace["inverse"] = lambda value, _p: inverse(value)
    exec(
        compile(
            ast.fix_missing_locations(ast.Module([function], [])),
            "<observed-regular-proposal>",
            "exec",
        ),
        namespace,
    )
    try:
        output = namespace["regular_proposal"](
            request["a"], request["b"], request["p"], relation, request["g"]
        )
    except (ValueError, ZeroDivisionError):
        output = None
    return dict(
        events=events, outputs=None if output is None else list(map(str, output))
    )


def csharp_source():
    proposal = (ROOT / "CSharp/Set8/SeaProposal.cs").read_text(encoding="utf8")
    regular = (ROOT / "CSharp/Set8/SeaRegular.cs").read_text(encoding="utf8")
    number = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    arithmetic = block(proposal, "internal sealed record Arithmetic<T>(")
    arithmetic = arithmetic.replace(
        "Func<T, int, T> Power)",
        "Func<T, int, T> Power, Func<T,T,int,int,T>? PartialOverride=null)",
    )
    arithmetic = arithmetic.replace(
        "T result = Constant(0);",
        "if(PartialOverride!=null)return PartialOverride(x,y,dx,dy);\n"
        "            T result = Constant(0);",
    )
    start = proposal.index("internal static Arithmetic<BigInteger> FieldArithmetic(")
    factory = proposal[start : proposal.index(";", start) + 1].replace(
        "FieldArithmetic(", "BaseArithmetic(", 1
    )
    source = block(regular, "internal static class SeaRegular")
    source = source.replace(
        "private static T Difference<T>", "internal static T Difference<T>"
    ).replace("private static T Fourth<T>", "internal static T Fourth<T>")
    source = source.replace("if (q.IsZero)", "if (Probe.Guard(q))").replace(
        "NumberTheory.Inverse(q, p)", "Probe.Inverse(q,p)"
    )
    function = block(
        regular,
        "internal static (BigInteger A, BigInteger B, BigInteger Sum) Proposal(",
    )
    body = function[function.index("{") + 1 : function.rindex("}")]
    body = (
        body.replace("var o = SeaProposal.FieldArithmetic(relation, p);", "")
        .replace("int ell = relation.Ell, s = relation.S;", "")
        .replace("a = c(a); b = c(b); g = c(g);", "")
    )
    before, after = body.split("Jet<BigInteger> four =", 1)
    after = after[after.index(";") + 1 :]
    before = before.replace("if (q.IsZero)", "if (Probe.Guard(q))")
    after = after.replace("NumberTheory.Inverse(q, p)", "Probe.Inverse(q,p)")
    aliases = "var c=o.Constant;var mul=o.Mul;var div=o.Div;var power=o.Power;"
    extras = (
        """
internal static BigInteger[] Prepare(SeaProposal.Arithmetic<BigInteger> o,
 int ell,int s,BigInteger a,BigInteger b,BigInteger g) {
"""
        + before
        + "return [q,j,h,gDot,o.Neg(j)];}\n"
        + """
internal static BigInteger[] Finish(SeaProposal.Arithmetic<BigInteger> o,
 int ell,int s,BigInteger q,BigInteger j,BigInteger h,BigInteger fv,BigInteger fd) {
"""
        + aliases
        + "BigInteger p=101;var four=new Jet<BigInteger>(fv,fd);"
        + after.replace("return (", "return [").replace("qInv));", "qInv)];")
        + "\n}\n"
    )
    source = source[: source.rindex("}")] + extras + "\n}\n"
    harness = (ROOT / "scripts/sea_regular_harness.cs.txt").read_text(encoding="utf8")
    return (
        harness + "\nstatic class EtaModular {internal sealed record Relation("
        "int Ell,int S,BigInteger[][] Coefficients);}\nstatic class NumberTheory {\n"
        + "\n".join(
            block(number, name)
            for name in (
                "public static BigInteger Mod(",
                "public static BigInteger Inverse(",
                "public static BigInteger PowModManual(",
            )
        )
        + "\n}\nstatic class SeaProposal {\n"
        + arithmetic
        + "\n"
        + factory
        + "\ninternal static Arithmetic<BigInteger> FieldArithmetic("
        "EtaModular.Relation r,BigInteger p)=>Probe.Wrap(BaseArithmetic(r,p));\n}\n"
        + source
    )


def numeric_cases():
    rng = random.Random(676)
    result = []
    for ell in (3, 5, 7, 11):
        relation = eta_modular_relation(ell, verification_terms=0)
        for p in (101, 1009):
            for a, b, g in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] + [
                (rng.randrange(1, p), rng.randrange(1, p), rng.randrange(1, p))
                for _ in range(10)
            ]:
                result.append(
                    dict(
                        mode="numeric",
                        ell=ell,
                        s=relation.s,
                        p=p,
                        a=a,
                        b=b,
                        g=g,
                        coefficients=relation.coefficients,
                    )
                )
    for p in (1, 2, 3, 5, 9, 25, 101):
        for a, b, g in (
            (1, 1, 1),
            (-17, 33, 29),
            (2**128 + 3, -(2**127) - 7, 2**130 + 1),
        ):
            result.append(
                dict(
                    mode="numeric",
                    ell=5,
                    s=6,
                    p=p,
                    a=a,
                    b=b,
                    g=g,
                    coefficients=((1, 0, -p), (), (p, 3, -2), (1,)),
                )
            )
    return result


def pins():
    paths = [
        "scripts/check_sea_regular_targets.py",
        "scripts/sea_regular_harness.cs.txt",
        "scripts/check_sea_target_programs.py",
        "scripts/check_sea_elkies_partials.py",
    ]
    paths += [
        f"{host}/Set8/{name}"
        for host, names in (
            (
                "Python",
                (
                    "sea_regular.py",
                    "sea_proposal.py",
                    "number_theory.py",
                    "eta_modular.py",
                ),
            ),
            ("CSharp", ("SeaRegular.cs", "SeaProposal.cs", "NumberTheory.cs")),
        )
        for name in names
    ]
    paths += [f"lean/{module}.lean" for module in MODULES]
    paths += [
        f"docs/benchmarks/{name}-checks.json"
        for name in (
            "sea-field-tangent",
            "sea-elkies-partial",
            "sea-sparse-partial",
            "sea-target-program",
        )
    ]
    return {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    before = pins()
    requests = [
        dict(mode="schedule", route=route, ell=ell, s=s, fail=0)
        for ell in (3, 5, 7, 11, 19, 2147483647)
        for s in (1, 2, 3, 4, 6, 12, 2147483647)
        for route in COUNTS
    ]
    requests += [
        dict(mode="schedule", route=route, ell=5, s=6, fail=index)
        for route, count in COUNTS.items()
        for index in range(1, count + 1)
    ]
    schedules = len(requests)
    numerical = numeric_cases()
    requests += numerical
    encoded = [
        request
        if request["mode"] == "schedule"
        else request
        | {name: str(request[name]) for name in ("p", "a", "b", "g")}
        | {"coefficients": [[str(c) for c in row] for row in request["coefficients"]]}
        for request in requests
    ]
    with (
        patch.object(build, "WORK", WORK),
        patch.object(build, "csharp_source", csharp_source),
    ):
        native = build.csharp_schedules(encoded)
    calls = partials = accepted = rejected = 0
    for request, actual in zip(requests[:schedules], native[:schedules], strict=True):
        expected = expected_schedule(request)
        assert python_schedule(request) == expected, ("Python schedule", request)
        assert actual == expected, ("CSharp schedule", request)
        calls += len(expected["events"])
    numeric_calls = dict(python=0, csharp=0)
    for request, actual in zip(numerical, native[schedules:], strict=True):
        py_expected, checked = numeric_model(request, False)
        cs_expected, checked_cs = numeric_model(request, True)
        assert checked == checked_cs
        assert python_numeric(request) == py_expected, ("Python numeric", request)
        assert actual == cs_expected, ("CSharp numeric", request)
        assert py_expected["outputs"] == cs_expected["outputs"]
        partials += checked
        accepted += py_expected["outputs"] is not None
        rejected += py_expected["outputs"] is None
        numeric_calls["python"] += len(py_expected["events"])
        numeric_calls["csharp"] += len(cs_expected["events"])
    assert before == pins(), "Sources changed during validation"
    receipt = dict(
        passed=True,
        pureMathematicsOnly=True,
        sourcesStableDuringRun=True,
        sourceSha256=before,
        scheduleScenarios=schedules,
        scheduleCallsPerHost=calls,
        syntheticRejectionPrefixes=sum(COUNTS.values()),
        sourceCounts=COUNTS,
        numericScenarios=len(numerical),
        accepted=accepted,
        rejected=rejected,
        numericScalarCalls=numeric_calls,
        independentlyCheckedPartialsPerHost=partials,
        independentRepeatedDerivativeReference=True,
        allNumericalScalarCallsChecked=True,
        scope=(
            "Literal regular eta preparation/Fourth/finish, including "
            "normalization, q guard, repeated partials and standalone inverse. "
            "Actual host numeric scalar traces agree with the Lean-schedule "
            "composition and an independent derivative reference. Mathematical "
            "work units are proved separately; no timing, protocol or "
            "distribution claim."
        ),
    )
    if not args.preflight:
        (ROOT / "docs/benchmarks/sea-regular-target-checks.json").write_text(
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
