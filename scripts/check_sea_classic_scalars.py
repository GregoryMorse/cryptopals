"""Validate classic scalar schedules and source arithmetic; root work remains open."""

from __future__ import annotations

import argparse
import ast
import copy
import json
import math
import random
import re
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch

import check_sea_target_programs as build
from _common import ROOT, entrypoint
from _sea_classic_source import source_stages
from check_sea_elkies_partials import block

from Python.Set8 import sea_elkies
from Python.Set8.eta_modular import eta_modular_relation
from Python.Set8.number_theory import inverse, pow_mod_manual
from Python.Set8.prime_field import square_root_manual

WORK = ROOT / "outputs/research/sea-classic-scalars"
MODULES = (
    "SEARawIntegerPowerWork",
    "SEAHeightProgram",
    "SEAHeightProgramSemantics",
    "SEAClassicRawWork",
    "SEAClassicRawSemantics",
    "SEAClassicTargetProgram",
    "SEAClassicTargetWork",
    "SEAClassicTargetInputs",
)
SUPPORT_MODULES = ("SEAClassicRawSyntax",)


def bits(value):
    return abs(value).bit_length()


def derivative_reference(matrix, x, y, p, dx, dy):
    coefficients = [list(row) for row in matrix]
    for _ in range(dx):
        coefficients = [[i * c for c in row] for i, row in enumerate(coefficients)][1:]
    for _ in range(dy):
        coefficients = [[j * c for j, c in enumerate(row)][1:] for row in coefficients]
    value = 0
    for row in reversed(coefficients):
        column = 0
        for coefficient in reversed(row):
            column = (column * y + coefficient) % p
        value = (value * x + column) % p
    return value


class Backend:
    def __init__(self, request):
        self.request = request
        self.p = request["p"]
        self.relation = SimpleNamespace(
            ell=request["ell"], s=request["s"], coefficients=request["coefficients"]
        )
        self.events = []
        self.inverses = self.partials = self.nodes = 0
        self.branch = "unreached"

    def normal(self, value):
        result = value % self.p
        self.events.append(["normalize", str(value), str(result)])
        return result

    def inverse(self, value):
        self.inverses += 1
        if self.inverses == self.request.get("failInverse", 0):
            self.events.append(["inverse", str(value), None])
            raise ValueError("Synthetic inverse rejection")
        try:
            result = inverse(value, self.p)
        except ValueError:
            assert self.p <= 1 or math.gcd(value, self.p) != 1
            self.events.append(["inverse", str(value), None])
            raise
        assert result == pow(value, -1, self.p)
        self.events.append(["inverse", str(value), str(result)])
        return result

    def power(self, value, exponent):
        result = pow_mod_manual(value, exponent, self.p)
        assert result == pow(value, exponent, self.p)
        self.events.append(["power", str(value), str(exponent), str(result)])
        return result

    def partial(self, x, y, dx, dy):
        result = sea_elkies._partial(self.relation, x, y, self.p, dx, dy)
        assert result == derivative_reference(
            self.relation.coefficients, x, y, self.p, dx, dy
        )
        self.partials += 1
        self.events.append(["partial", str(x), str(y), dx, dy, str(result)])
        return result

    def root(self, value):
        budget = bits(self.p)
        try:
            result = square_root_manual(value, self.p, nonresidue_budget=budget)
        except ArithmeticError:
            assert self.p > 3 and self.p % 4 == 1
            assert all(
                pow(n, (self.p - 1) // 2, self.p) != self.p - 1
                for n in range(2, min(self.p, 2 + budget))
            )
            self.events.append(["root", str(value), budget, None, True])
            raise
        if result is not None:
            assert 0 <= result < self.p and result <= self.p - result
            assert result * result % self.p == value % self.p
        else:
            assert pow(value, (self.p - 1) // 2, self.p) == self.p - 1
        self.events.append(
            ["root", str(value), budget, None if result is None else str(result), False]
        )
        return result

    def report(self, function):
        try:
            result = function()
            return dict(
                status="ok",
                outputs=[[str(v) for v in row] for row in result],
                events=self.events,
            )
        except (ValueError, ArithmeticError, ZeroDivisionError):
            return dict(status="error", outputs=None, events=self.events)


class NormalizeSource(ast.NodeTransformer):
    def visit_BinOp(self, node):
        node = self.generic_visit(node)
        if isinstance(node.op, ast.Mod):
            assert isinstance(node.right, ast.Name) and node.right.id == "p"
            return ast.copy_location(
                ast.Call(ast.Name("_classic_normalize", ast.Load()), [node.left], []),
                node,
            )
        return node


def python_actual(request):
    backend = Backend(request)
    tree = ast.parse((ROOT / "Python/Set8/sea_elkies.py").read_text(encoding="utf8"))
    function = next(
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "_isogenous_curves"
    )
    function = NormalizeSource().visit(copy.deepcopy(function))
    namespace = sea_elkies.__dict__.copy()
    namespace.update(
        _classic_normalize=backend.normal,
        inverse=lambda value, p: backend.inverse(value),
        pow_mod_manual=lambda value, exponent, p: backend.power(value, exponent),
        _partial=lambda relation, x, y, p, dx, dy: backend.partial(x, y, dx, dy),
        square_root_manual=lambda value, p, nonresidue_budget: backend.root(value),
    )
    exec(
        compile(
            ast.fix_missing_locations(ast.Module([function], [])),
            "<observed original classic scalar source>",
            "exec",
        ),
        namespace,
    )
    return backend.report(
        lambda: list(
            namespace[function.name](
                request["a"], request["b"], request["p"], backend.relation, request["g"]
            )
        )
    )


def payload(text, request):
    for parameter in ("ell", "s"):
        text = text.replace(f"({parameter} : Int)", str(request[parameter]))
        if text == parameter:
            return request[parameter]
    return ast.literal_eval(text)


def read_lean_stages():
    source = (ROOT / "lean/SEAClassicTargetProgram.lean").read_text(encoding="utf8")
    expected = source_stages()
    for host, stages in expected.items():
        for stage, data in stages.items():
            name = host + stage.capitalize()
            text = (
                source.split(f"def {name}Code ", 1)[1]
                .split(":= [", 1)[1]
                .split("\n]", 1)[0]
            )
            code = []
            for expression, left, right in re.findall(r"⟨\.(.*),(\d+),(\d+)⟩", text):
                op, *arguments = expression.split(" ", 1)
                values = re.findall(r"\((.*)\)", arguments[0]) if arguments else []
                if op == "partialDerivative":
                    values = re.findall(r"\(([^()]*)\)", arguments[0])
                datum = (
                    values
                    if op == "partialDerivative"
                    else (values[0] if values else None)
                )
                code.append(
                    dict(operation=op, left=int(left), right=int(right), payload=datum)
                )
            assert code == data["code"], (host, stage)
            for index, item in enumerate(code, data["start"]):
                references = [] if item["operation"] == "constant" else [item["left"]]
                if item["operation"] in ("add", "sub", "mul", "partialDerivative"):
                    references.append(item["right"])
                assert all(register < index for register in references)
    return expected


def model(request, stages):
    backend = Backend(request)
    env = {0: request["a"], 1: request["b"], 2: request["g"]}
    widths = {key: bits(value) for key, value in env.items()}

    def run(stage):
        data = stages[stage]
        for index, item in enumerate(data["code"], data["start"]):
            op = item["operation"]
            left, right = (env.get(item[name], 0) for name in ("left", "right"))
            lb, rb = (widths.get(item[name], 0) for name in ("left", "right"))
            if op == "constant":
                value = payload(item["payload"], request)
                width = bits(value)
            elif op == "neg":
                value = -left
                width = lb
            elif op in ("add", "sub", "mul"):
                if op == "add":
                    value = left + right
                elif op == "sub":
                    value = left - right
                else:
                    value = left * right
                width = lb + rb if op == "mul" else max(lb, rb) + 1
            elif op == "integerPower":
                exponent = payload(item["payload"], request)
                value = 1
                for _ in range(exponent):
                    value *= left
                assert value == left**exponent
                width = exponent * lb + 1
            elif op == "normalize":
                value = backend.normal(left)
                width = bits(backend.p)
            elif op == "inverse":
                value = backend.inverse(left)
                width = bits(backend.p)
            elif op in ("modularPower", "quotientPower"):
                exponent = payload(item["payload"], request)
                if op == "quotientPower":
                    exponent = 12 // exponent
                value = backend.power(left, exponent)
                width = bits(backend.p)
            elif op == "partialDerivative":
                dx, dy = (payload(v, request) for v in item["payload"])
                value = backend.partial(left, right, dx, dy)
                width = bits(backend.p)
            else:
                raise AssertionError(op)
            assert bits(value) <= width, (stage, index, item, value, width)
            env[index] = value
            widths[index] = width
            backend.nodes += 1
        return {key: env[register] for key, register in data["outputs"].items()}

    def execute():
        before = run("prepare")
        dj = before.get("dj")
        backend.branch = "exceptional" if dj == 0 else "regular"
        if dj != 0:
            result = run("regular")
            return [(result["a"], result["b"], result["sum"])]
        argument = run("exceptional")["rootArgument"]
        root = backend.root(argument)
        if root is None:
            return []
        register = stages["signs"]["outputs"]["root"]
        env[register] = root
        widths[register] = bits(backend.p)
        result = run("signs")
        left, right = result["plus"], result["minus"]
        pair = (
            [left]
            if left == right
            else [left, right]
            if left < right
            else [right, left]
        )
        return [(result["a"], value, 0) for value in pair]

    result = backend.report(execute)
    return result, backend


def csharp_source():
    number = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    scalar = (ROOT / "CSharp/Set8/SeaElkies.cs").read_text(encoding="utf8")
    prime = (ROOT / "CSharp/Set8/PrimeField.cs").read_text(encoding="utf8")
    prime = prime.replace("using System.Numerics;", "").replace(
        "namespace Cryptopals.Set8;", ""
    )
    methods = "\n".join(
        block(number, f"public static BigInteger {name}(")
        for name in ("Mod", "Inverse", "PowModManual")
    )
    partial = block(scalar, "private static BigInteger Partial(").replace(
        "BigInteger Partial(", "BigInteger PartialCore(", 1
    )
    target = block(
        scalar,
        "private static IEnumerable<(BigInteger A, BigInteger B, BigInteger Sum)>"
        " IsogenousCurves(",
    )
    for original, replacement in (
        ("=> NumberTheory.Mod(v, p);", "=> Observe.Normal(v, p);"),
        ("=> NumberTheory.Inverse(v, p);", "=> Observe.Inverse(v, p);"),
        ("=> NumberTheory.PowModManual(v, n, p);", "=> Observe.Power(v, n, p);"),
        ("PrimeField.SquareRootManual(", "Observe.Root("),
    ):
        assert target.count(original) == 1, original
        target = target.replace(original, replacement)
    template = (ROOT / "scripts/sea_classic_harness.cs.txt").read_text(encoding="utf8")
    for marker, value in (
        ("__NUMBER_METHODS__", methods),
        ("__PRIME_FIELD__", prime),
        ("__PARTIAL_CORE__", partial),
        ("__ISOGENOUS__", target),
    ):
        assert template.count(marker) == 1
        template = template.replace(marker, value)
    return template


def cases():
    rng = random.Random(0xC1A551C)
    result = []
    for index in range(240):
        p = rng.choice((5, 7, 13, 17, 41, 101, 103, 193, 257, 1009))
        ell = rng.choice((3, 5, 7, 11, 19, 2147483647))
        s = rng.choice((1, 2, 3, 4, 6, 12, 0))
        values = [rng.randrange(-100 * p, 100 * p) for _ in range(3)]
        if index % 4 == 0:
            values[rng.randrange(3)] = rng.choice((-1, 1)) * (
                (1 << rng.randrange(65, 257)) + rng.randrange(p)
            )
        matrix = [
            [
                rng.randrange(-50 * p, 50 * p) if rng.randrange(3) else 0
                for _ in range(rng.randrange(5))
            ]
            for _ in range(rng.randrange(5))
        ]
        result.append(
            dict(
                p=p,
                ell=ell,
                s=s,
                a=values[0],
                b=values[1],
                g=values[2],
                coefficients=matrix,
            )
        )
    for p in (13, 17, 41, 101, 103, 193, 257):
        for a, b in ((1, 1), (2, 3), (5, 7)):
            e4 = -a * pow(3, -1, p) % p
            e6 = -b * pow(2, -1, p) % p
            delta = (e4**3 - e6**2) * pow(1728, -1, p) % p
            if not delta:
                continue
            j = e4**3 * pow(delta, -1, p) % p
            for g in (1, 2, 5, 7):
                ell = 5
                s = 3
                result.append(
                    dict(
                        p=p,
                        ell=ell,
                        s=s,
                        a=a,
                        b=b,
                        g=g,
                        coefficients=[[j * j - g, -2 * j, 1], [1]],
                    )
                )
    for p in (101, 103, 257):
        for ell in (3, 5, 7):
            relation = eta_modular_relation(ell, modulus=p)
            for a, b in ((1, 1), (2, 3)):
                for g in (1, 2, 5):
                    result.append(
                        dict(
                            p=p,
                            ell=ell,
                            s=relation.s,
                            a=a,
                            b=b,
                            g=g,
                            coefficients=[list(row) for row in relation.coefficients],
                        )
                    )
    return result


def pins():
    names = [f"lean/{module}.lean" for module in (*MODULES, *SUPPORT_MODULES)]
    names += [
        f"{host}/Set8/{name}"
        for host, files in (
            (
                "Python",
                (
                    "sea_elkies.py",
                    "number_theory.py",
                    "prime_field.py",
                    "eta_modular.py",
                ),
            ),
            ("CSharp", ("SeaElkies.cs", "NumberTheory.cs", "PrimeField.cs")),
        )
        for name in files
    ]
    names += [
        "scripts/check_sea_classic_scalars.py",
        "scripts/_sea_classic_source.py",
        "scripts/sea_classic_harness.cs.txt",
        "scripts/check_sea_target_programs.py",
        "scripts/check_sea_elkies_partials.py",
    ]
    names += [
        f"docs/benchmarks/{name}-checks.json"
        for name in ("sea-elkies-partial", "sea-field-tangent")
    ]
    return {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    before = pins()
    stages = read_lean_stages()
    requests = cases()
    for branch in ("regular", "exceptional"):
        for request in requests:
            expected, profile = model(request, stages["python"])
            if (
                profile.branch == branch
                and expected["status"] == "ok"
                and expected["outputs"]
            ):
                requests += [
                    request | dict(failInverse=index)
                    for index in range(1, profile.inverses + 1)
                ]
                break
        else:
            raise AssertionError("Missing complete native branch: " + branch)
    encoded = [
        request
        | {name: str(request[name]) for name in ("p", "a", "b", "g")}
        | dict(coefficients=[[str(c) for c in row] for row in request["coefficients"]])
        for request in requests
    ]
    with (
        patch.object(build, "WORK", WORK),
        patch.object(build, "csharp_source", csharp_source),
    ):
        native = build.csharp_schedules(encoded)
    counters = dict(
        accepted=0, rejected=0, empty=0, regular=0, exceptional=0, unreached=0
    )
    nodes = dict(python=0, csharp=0)
    partials = boundaries = 0
    synthetic = 0
    for request, actual in zip(requests, native, strict=True):
        py, pp = model(request, stages["python"])
        cs, cp = model(request, stages["csharp"])
        assert python_actual(request) == py, ("Python source", request)
        assert actual == cs, ("CSharp source", request, actual, cs)
        assert py == cs, ("Host value/ordered boundary agreement", request)
        nodes["python"] += pp.nodes
        nodes["csharp"] += cp.nodes
        assert pp.partials == cp.partials
        partials += pp.partials
        boundaries += len(py["events"])
        counters[pp.branch] += 1
        counters[
            "rejected"
            if py["status"] == "error"
            else "accepted"
            if py["outputs"]
            else "empty"
        ] += 1
        synthetic += bool(request.get("failInverse"))
    assert before == pins(), "Source changed during validation"
    report = dict(
        passed=True,
        pureMathematicsOnly=True,
        sourcesStableDuringRun=True,
        sourceSha256=before,
        scenarios=len(requests),
        syntheticRejectingInversePrefixes=synthetic,
        sourceCounts={
            host: {stage: len(data["code"]) for stage, data in views.items()}
            for host, views in stages.items()
        },
        **counters,
        rawRpnNodesChecked=nodes,
        independentPartialEvaluationsPerHost=partials,
        orderedBoundariesPerHost=boundaries,
        everyNormalizerInversePowerPartialRootBoundaryChecked=True,
        independentRepeatedDerivativeHornerReference=True,
        manualIntegerPowerAndSignPairCrossChecked=True,
        rootResultsChecked=True,
        rootBitWorkProved=False,
        fullClassicTargetCostClosed=False,
        scope=(
            "Both original classic target bodies, all ordered arithmetic "
            "boundaries, literal unreduced expression nodes and original-input "
            "node heights. Manual inverse/modular powers and partials have "
            "independent references. Root results/control are checked; complete "
            "square-root bit work and whole classic target composition remain "
            "open. No timing, protocol or distribution claim."
        ),
    )
    if not args.preflight:
        (ROOT / "docs/benchmarks/sea-classic-scalar-checks.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8"
        )
    print(
        json.dumps(
            {name: value for name, value in report.items() if name != "sourceSha256"},
            indent=2,
        )
    )


if __name__ == "__main__":
    entrypoint(main)
