"""Source-pinned mathematical comparison of the four scalar partial routes."""

# Literal CSharp observation fragments retain their source statements.
# ruff: noqa: E501

from __future__ import annotations

import argparse
import ast
import json
import os
import random
import re
import subprocess
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from types import SimpleNamespace
from typing import Generic, TypeVar

from _common import ROOT, entrypoint

MODULES = (
    "SEAFieldScalarWork",
    "SEAFieldPowerWork",
    "SEAElkiesFallingWork",
    "SEAElkiesMonomialScale",
    "SEAElkiesMonomialWork",
    "SEAElkiesPartialStep",
    "SEAElkiesPartialStream",
    "SEAElkiesPartialLayout",
    "SEAElkiesPartialControl",
    "SEAElkiesPartialSemantics",
    "SEAElkiesPartialWork",
    "SEAElkiesPartialInputs",
    "SEAElkiesPartialNative",
)
HOST_SOURCES = (
    "Python/Set8/number_theory.py",
    "CSharp/Set8/NumberTheory.cs",
    "Python/Set8/sea_elkies.py",
    "CSharp/Set8/SeaElkies.cs",
    "Python/Set8/sea_proposal.py",
    "CSharp/Set8/SeaProposal.cs",
)
WORK = ROOT / "outputs/research/sea-elkies-partials"


class Observation:
    def __init__(self):
        self.rows = []
        self.cells = []
        self.selected = []
        self.scales = []
        self.sums = []
        self.normalizations = []
        self.powers = []
        self.raw_products = []
        self.current = None

    def row(self, i):
        self.rows.append(i)

    def cell(self, i, j, coefficient):
        self.cells.append([i, j, str(coefficient)])

    def select(self, i, j, coefficient):
        self.selected.append([i, j, str(coefficient)])

    def scale(self, axis, i, j, k, coefficient):
        self.scales.append([axis, i, j, k, str(coefficient)])

    def sum(self, value):
        self.sums.append(str(value))

    def normal(self, value, modulus):
        result = value % modulus
        self.normalizations.append([str(value), str(result)])
        return result

    def raw_product(self, left, right, phase):
        result = left * right
        self.raw_products.append([phase, str(left), str(right), str(result)])
        return result

    def begin(self, value, exponent):
        self.current = dict(
            input=str(value),
            exponent=str(exponent),
            rounds=[],
            updates=[],
            squares=[],
            result="",
        )
        self.powers.append(self.current)

    def round(self, exponent, acc, base):
        self.current["rounds"].append([str(exponent), str(acc), str(base)])

    def product(self, left, right, square):
        self.current["squares" if square else "updates"].append([str(left), str(right)])

    def end(self, result):
        self.current["result"] = str(result)
        self.current = None

    def trace(self):
        return {
            name: getattr(self, name)
            for name in (
                "rows",
                "cells",
                "selected",
                "scales",
                "sums",
                "normalizations",
                "powers",
            )
        } | dict(rawProducts=self.raw_products)


def hook(name, *arguments):
    return ast.Expr(
        ast.Call(
            ast.Attribute(ast.Name("_obs", ast.Load()), name, ast.Load()),
            list(arguments),
            [],
        )
    )


def name(value):
    return ast.Name(value, ast.Load())


class ObservePartial(ast.NodeTransformer):
    def visit_FunctionDef(self, node):
        node.returns = None
        for argument in node.args.args:
            argument.annotation = None
        return self.generic_visit(node)

    def visit_For(self, node):
        node = self.generic_visit(node)
        if isinstance(node.target, ast.Tuple):
            variables = [part.id for part in node.target.elts]
            if variables == ["i", "row"]:
                node.body.insert(0, hook("row", name("i")))
            elif variables == ["j", "coefficient"]:
                node.body.insert(
                    0, hook("cell", name("i"), name("j"), name("coefficient"))
                )
                guard = next(
                    i
                    for i, item in enumerate(node.body)
                    if isinstance(item, ast.If)
                    and any(isinstance(x, ast.Continue) for x in item.body)
                )
                node.body.insert(
                    guard + 1, hook("select", name("i"), name("j"), name("coefficient"))
                )
        elif isinstance(node.target, ast.Name) and node.target.id == "k":
            axis = "x" if node.iter.args[0].id == "dx" else "y"
            node.body.append(
                hook(
                    "scale",
                    ast.Constant(axis),
                    name("i"),
                    name("j"),
                    name("k"),
                    name("coefficient"),
                )
            )
        return node

    def visit_AugAssign(self, node):
        node = self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.target.id == "result":
            expression = node.value
            left = ast.Call(
                ast.Attribute(name("_obs"), "raw_product", ast.Load()),
                [expression.left.left, expression.left.right, ast.Constant("left")],
                [],
            )
            node.value = ast.Call(
                ast.Attribute(name("_obs"), "raw_product", ast.Load()),
                [left, expression.right, ast.Constant("term")],
                [],
            )
            return [node, hook("sum", name("result"))]
        return node

    def visit_Assign(self, node):
        node = self.generic_visit(node)
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "result"
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "add"
        ):
            return [node, hook("sum", name("result"))]
        return node

    def visit_BinOp(self, node):
        node = self.generic_visit(node)
        if (
            isinstance(node.op, ast.Mod)
            and isinstance(node.right, ast.Name)
            and node.right.id == "p"
        ):
            return ast.Call(
                ast.Attribute(name("_obs"), "normal", ast.Load()),
                [node.left, node.right],
                [],
            )
        return node


class ObservePower(ast.NodeTransformer):
    def visit_FunctionDef(self, node):
        node.returns = None
        for argument in node.args.args:
            argument.annotation = None
        return self.generic_visit(node)

    def visit_While(self, node):
        node = self.generic_visit(node)
        node.body.insert(
            0, hook("round", name("exponent"), name("result"), name("base"))
        )
        return node

    def visit_Assign(self, node):
        node = self.generic_visit(node)
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.BinOp)
            and isinstance(node.value.op, ast.Mod)
            and isinstance(node.value.left, ast.BinOp)
            and isinstance(node.value.left.op, ast.Mult)
        ):
            target = node.targets[0].id
            return [
                hook(
                    "product",
                    node.value.left.left,
                    node.value.left.right,
                    ast.Constant(target == "base"),
                ),
                node,
            ]
        return node

    def visit_AugAssign(self, node):
        if (
            isinstance(node.target, ast.Name)
            and node.target.id == "base"
            and isinstance(node.op, ast.Mod)
        ):
            return ast.Assign(
                [node.target],
                ast.Call(
                    ast.Attribute(name("_obs"), "normal", ast.Load()),
                    [name("base"), node.value],
                    [],
                ),
            )
        return self.generic_visit(node)


def python_code():
    number = ast.parse((ROOT / HOST_SOURCES[0]).read_text(encoding="utf8"))
    raw = ast.parse((ROOT / HOST_SOURCES[2]).read_text(encoding="utf8"))
    generic = ast.parse((ROOT / HOST_SOURCES[4]).read_text(encoding="utf8"))
    power = next(
        n
        for n in number.body
        if isinstance(n, ast.FunctionDef) and n.name == "pow_mod_manual"
    )
    partial = next(
        n for n in raw.body if isinstance(n, ast.FunctionDef) and n.name == "_partial"
    )
    arithmetic = next(
        n
        for n in generic.body
        if isinstance(n, ast.ClassDef) and n.name == "Arithmetic"
    )
    field = next(
        n
        for n in generic.body
        if isinstance(n, ast.FunctionDef) and n.name == "field_arithmetic"
    )
    tree = ast.Module(
        [
            ObservePower().visit(power),
            ObservePartial().visit(partial),
            ObservePartial().visit(arithmetic),
            ObservePartial().visit(field),
        ],
        [],
    )
    return compile(
        ast.fix_missing_locations(tree),
        "<observed literal scalar partial sources>",
        "exec",
        dont_inherit=True,
    )


PYTHON_CODE = python_code()


def python_actual(request):
    observer = Observation()
    namespace = dict(
        _obs=observer,
        dataclass=dataclass,
        Generic=Generic,
        Callable=Callable,
        T=TypeVar("T"),
        __name__="cryptopals_mathematics_observation",
    )
    exec(PYTHON_CODE, namespace)
    manual = namespace["pow_mod_manual"]

    def power(base, exponent, modulus):
        observer.begin(base, exponent)
        result = manual(base, exponent, modulus)
        observer.end(result)
        return result

    namespace["pow_mod_manual"] = power
    relation = SimpleNamespace(
        coefficients=tuple(tuple(row) for row in request["coefficients"])
    )
    x, y, p, dx, dy = (request[k] for k in ("x", "y", "p", "dx", "dy"))
    if request["reduced"]:
        ops = namespace["field_arithmetic"](relation, p)
        result = ops.partial(x, y, dx, dy)
    else:
        result = namespace["_partial"](relation, x, y, p, dx, dy)
    return dict(value=str(result), trace=observer.trace())


def block(source, marker):
    start = source.index(marker)
    opening = source.index("{", start)
    depth = 1
    for i in range(opening + 1, len(source)):
        depth += (source[i] == "{") - (source[i] == "}")
        if depth == 0:
            return source[start : i + 1]
    raise AssertionError(marker)


def observe_csharp_partial(source, raw):
    source, count = re.subn(
        r"for \(int i = dx; i < [^;]+; \+\+i\)\s*",
        lambda m: m[0] + "{ Observation.rows.Add(i);\n",
        source,
    )
    assert count == 1
    source, count = re.subn(
        r"BigInteger coefficient = [^;]+;",
        lambda m: m[0] + " Observation.Cell(i,j,coefficient);",
        source,
    )
    assert count == 1
    source = source.replace(
        "if (coefficient.IsZero) continue;",
        "if (coefficient.IsZero) continue; Observation.Select(i,j,coefficient);",
    )
    for axis, index in (("x", "i"), ("y", "j")):
        original = f"coefficient *= {index} - k;"
        assert source.count(original) == 1
        source = source.replace(
            original,
            "{" + original + f' Observation.Scale("{axis}",i,j,k,coefficient);' + "}",
        )
    if raw:
        source, count = re.subn(
            r"result \+= coefficient \* (NumberTheory\.PowModManual\(x, i - dx, p\))\s*\* (NumberTheory\.PowModManual\(y, j - dy, p\));",
            lambda m: (
                "result += Observation.RawProduct(Observation.RawProduct(coefficient,"
                + m[1]
                + ',"left"),'
                + m[2]
                + ',"term"); Observation.Sum(result);'
            ),
            source,
        )
        assert count == 1
        source = source.replace(
            "return NumberTheory.Mod(result, p);",
            "}\n return NumberTheory.Mod(result, p);",
        )
        source = source.replace(
            "private static BigInteger Partial", "internal static BigInteger Partial"
        )
    else:
        original = "result = Add(result, Mul(Constant(coefficient), term));"
        assert source.count(original) == 1
        source = source.replace(
            original,
            original + " if (result is BigInteger observed) Observation.Sum(observed);",
        )
        source = source.replace("return result;", "}\n return result;")
    return source


CS_SUPPORT = r"""
internal static class Observation {
    internal sealed class PowerTrace {
        public string input {get;init;}="";
        public string exponent {get;init;}="";
        public List<string[]> rounds {get;}=[];
        public List<string[]> updates {get;}=[];
        public List<string[]> squares {get;}=[];
        public string result {get;set;}="";
    }
    internal static List<int> rows=[];
    internal static List<object[]> cells=[],selected=[],scales=[];
    internal static List<string> sums=[];
    internal static List<string[]> normalizations=[];
    internal static List<string[]> rawProducts=[];
    internal static List<PowerTrace> powers=[];
    private static PowerTrace? current;
    internal static string D(BigInteger value)=>value.ToString(CultureInfo.InvariantCulture);
    internal static void Reset(){ rows=[];cells=[];selected=[];scales=[];sums=[];normalizations=[];powers=[];rawProducts=[];current=null; }
    internal static void Cell(int i,int j,BigInteger c)=>cells.Add([i,j,D(c)]);
    internal static void Select(int i,int j,BigInteger c)=>selected.Add([i,j,D(c)]);
    internal static void Scale(string axis,int i,int j,int k,BigInteger c)=>scales.Add([axis,i,j,k,D(c)]);
    internal static void Sum(BigInteger value)=>sums.Add(D(value));
    internal static void Normal(BigInteger value,BigInteger result)=>normalizations.Add([D(value),D(result)]);
    internal static BigInteger RawProduct(BigInteger left,BigInteger right,string phase){BigInteger value=left*right;rawProducts.Add([phase,D(left),D(right),D(value)]);return value;}
    internal static void Begin(BigInteger value,BigInteger exponent){ current=new(){input=D(value),exponent=D(exponent)};powers.Add(current); }
    internal static void Round(BigInteger exponent,BigInteger acc,BigInteger value)=>current!.rounds.Add([D(exponent),D(acc),D(value)]);
    internal static void Product(BigInteger left,BigInteger right,bool square){ if(square)current!.squares.Add([D(left),D(right)]);else current!.updates.Add([D(left),D(right)]); }
    internal static void End(BigInteger result){ current!.result=D(result);current=null; }
    internal static object Trace()=>new{rows,cells,selected,scales,sums,normalizations,powers,rawProducts};
}
internal static class Program {
    private static BigInteger B(JsonElement value)=>BigInteger.Parse(value.GetString()!,CultureInfo.InvariantCulture);
    internal static void Main(){ string? line;while((line=Console.ReadLine()) is not null){
        using var doc=JsonDocument.Parse(line);var r=doc.RootElement;
        var p=B(r.GetProperty("p"));var x=B(r.GetProperty("x"));var y=B(r.GetProperty("y"));
        int dx=r.GetProperty("dx").GetInt32(),dy=r.GetProperty("dy").GetInt32();
        BigInteger[][] coefficients=r.GetProperty("coefficients").EnumerateArray().Select(row=>row.EnumerateArray().Select(B).ToArray()).ToArray();
        var relation=new EtaModular.Relation(coefficients);Observation.Reset();
        BigInteger value=r.GetProperty("reduced").GetBoolean()?SeaProposal.FieldArithmetic(relation,p).Partial(x,y,dx,dy):SeaElkies.Partial(relation,x,y,p,dx,dy);
        Console.WriteLine(JsonSerializer.Serialize(new{value=Observation.D(value),trace=Observation.Trace()}));
    }}
}
"""


def csharp_source():
    number = (ROOT / HOST_SOURCES[1]).read_text(encoding="utf8")
    raw = (ROOT / HOST_SOURCES[3]).read_text(encoding="utf8")
    generic = (ROOT / HOST_SOURCES[5]).read_text(encoding="utf8")
    power = block(number, "public static BigInteger PowModManual(")
    power = power.replace(
        "if (exponent < 0", "Observation.Begin(value,exponent);\n if (exponent < 0"
    )
    power = power.replace(
        "while (exponent > 0)\n        {",
        "while (exponent > 0)\n        { Observation.Round(exponent,result,value);",
    )
    power = power.replace(
        "if (!exponent.IsEven) result = result * value % modulus;",
        "if (!exponent.IsEven) { Observation.Product(result,value,false); result = result * value % modulus; }",
    )
    power = power.replace(
        "value = value * value % modulus;",
        "Observation.Product(value,value,true); value = value * value % modulus;",
    )
    power = power.replace("return result;", "Observation.End(result); return result;")
    normal = block(number, "public static BigInteger Mod(")
    normal = normal.replace(
        "return result.Sign < 0 ? result + modulus : result;",
        "BigInteger returned=result.Sign < 0 ? result + modulus : result; Observation.Normal(value,returned); return returned;",
    )
    inverse = block(number, "public static BigInteger Inverse(")
    partial = observe_csharp_partial(
        block(raw, "private static BigInteger Partial("), True
    )
    arithmetic = observe_csharp_partial(
        block(generic, "internal sealed record Arithmetic<T>"), False
    )
    start = generic.index("internal static Arithmetic<BigInteger> FieldArithmetic(")
    end = generic.index(
        "internal static Arithmetic<BigInteger[]> QuotientArithmetic(", start
    )
    field = generic[start:end]
    return (
        "using System.Numerics;using System.Text.Json;using System.Globalization;\nnamespace Cryptopals.Set8;\n"
        + "internal static class EtaModular{internal sealed record Relation(BigInteger[][] Coefficients);}\n"
        + "internal static class NumberTheory{"
        + power
        + normal
        + inverse
        + "}\n"
        + "internal static class SeaElkies{"
        + partial
        + "}\n"
        + "internal static class SeaProposal{"
        + arithmetic
        + field
        + "}\n"
        + CS_SUPPORT
    )


def bits(value):
    return abs(value).bit_length()


def charge(left, right):
    return (bits(left) + bits(right) + 1) ** 2


def normal_cost(csharp, p, value):
    if not csharp:
        return charge(value, p) + 2
    remainder = (abs(value) % p) * (-1 if value < 0 else 1)
    return (
        charge(value, p)
        + charge(remainder, 0)
        + (charge(remainder, p) if remainder < 0 else 0)
        + 5
    )


def normal_budget(p, input_bits):
    return 3 * (2 * (input_bits + bits(p) + 1) + 1) ** 2 + 5


def scalar_budget(p, input_bits):
    return (2 * input_bits + 1) ** 2 + normal_budget(p, 2 * input_bits + 1) + 3


def power_budget(p, input_bits, exponent_bits):
    field = bits(p)
    unit = (2 * field + 1) ** 2 + (3 * field + 1) ** 2 + 4
    control = (
        (exponent_bits + 1) ** 2
        + (exponent_bits + 3) ** 2
        + (exponent_bits + 2) ** 2
        + exponent_bits
        + 6
    )
    preparation = (
        (exponent_bits + 1) ** 2
        + (field + 1) ** 2
        + (field + 2) ** 2
        + normal_budget(p, input_bits)
        + 10
    )
    return exponent_bits * (2 * unit + control) + 1 + preparation


def falling_budget(width, input_bits, count):
    total = input_bits + count * bits(width)
    unit = 4 * (2 * (total + bits(width) + 2) + 1) ** 2 + 6
    return (bits(width) + 1) ** 2 + 2 + count * unit + (2 * bits(width) + 1) ** 2 + 1


def term_budget(request):
    rows = len(request["coefficients"])
    columns = request["width"]
    p, dx, dy, h, xb, yb = (
        request[n] for n in ("p", "dx", "dy", "coefficientBits", "xBits", "yBits")
    )
    scaled = h + dx * bits(rows) + dy * bits(columns)
    core = (
        normal_budget(p, scaled) + 2 * scalar_budget(p, bits(p))
        if request["reduced"]
        else 2 * (2 * (scaled + 2 * bits(p) + 1) + 1) ** 2 + 2
    )
    return (
        falling_budget(rows, h, dx)
        + falling_budget(columns, h + dx * bits(rows), dy)
        + power_budget(p, xb, bits(rows))
        + power_budget(p, yb, bits(columns))
        + core
        + (2 * bits(rows) + 1) ** 2
        + (2 * bits(columns) + 1) ** 2
        + 6
    )


def control_cost(request, csharp):
    matrix, dx, dy = (request[n] for n in ("coefficients", "dx", "dy"))

    def setup(order):
        return charge(order, 0) + 2 if csharp else 2

    total = setup(dx)
    for i, row in enumerate(matrix):
        if csharp and i < dx:
            continue
        total += charge(i, len(matrix) if csharp else dx) + charge(i, 1) + 4
        if i < dx:
            continue
        total += setup(dy)
        for j, coefficient in enumerate(row):
            if csharp and j < dy:
                continue
            total += charge(j, len(row) if csharp else dy) + charge(j, 1)
            total += 4 if j < dy else charge(coefficient, 0) + 6
        total += charge(max(len(row), dy), len(row)) + 1 if csharp else 1
    return total + (charge(max(len(matrix), dx), len(matrix)) + 1 if csharp else 1)


def full_budget(request):
    rows, columns = len(request["coefficients"]), request["width"]
    h, dx, dy, p = (request[n] for n in ("coefficientBits", "dx", "dy", "p"))
    q = (2 * (bits(rows + columns + dx + dy + 2) + h + 2) + 1) ** 2
    row_budget = columns * (3 * q + 6) + 2 * q + 5
    controls = rows * (row_budget + 2 * q + 4) + 2 * q + 5
    term_bits = h + dx * bits(rows) + dy * bits(columns) + 2 * bits(p)
    total_bits = term_bits + bits(rows * columns + 1)
    add_budget = (
        scalar_budget(p, bits(p))
        if request["reduced"]
        else (2 * total_bits + 1) ** 2 + 2
    )
    initial = normal_budget(p, 0) + 1 if request["reduced"] else 1
    final = 0 if request["reduced"] else normal_budget(p, total_bits)
    return (
        controls
        + initial
        + rows * columns * (term_budget(request) + add_budget)
        + final
    )


def expected(request, csharp, totals):
    obs = Observation()
    p, x, y, dx, dy = (request[n] for n in ("p", "x", "y", "dx", "dy"))
    matrix, reduced = request["coefficients"], request["reduced"]
    rows, columns, h = len(matrix), request["width"], request["coefficientBits"]

    def normal(value):
        price = normal_cost(csharp, p, value)
        assert price <= normal_budget(p, bits(value))
        return obs.normal(value, p), price

    def operation(left, right, addition=False):
        raw = left + right if addition else left * right
        value, price = normal(raw)
        return value, charge(left, right) + price + 3

    def power(base, exponent):
        original, start = base, exponent
        obs.begin(base, exponent)
        price = (
            charge(exponent, 0)
            + charge(p, 0)
            + charge(1, p)
            + normal_cost(csharp, p, base)
            + 10
        )
        acc, base = 1 % p, obs.normal(base, p)
        while exponent:
            obs.round(exponent, acc, base)
            if exponent & 1:
                obs.product(acc, base, False)
                price += charge(acc, base) + charge(acc * base, p) + 4
                acc = acc * base % p
            obs.product(base, base, True)
            price += charge(base, base) + charge(base * base, p) + 4
            base = base * base % p
            price += (
                charge(exponent, 0)
                + charge(exponent, 2)
                + charge(exponent, 1)
                + bits(exponent)
                + 6
            )
            exponent >>= 1
        price += 1
        obs.end(acc)
        assert len(obs.powers[-1]["rounds"]) == bits(start)
        assert len(obs.powers[-1]["updates"]) == start.bit_count()
        assert len(obs.powers[-1]["squares"]) == bits(start)
        assert acc == pow(original, start, p)
        return acc, price

    def falling(value, index, count, width, input_bits, axis, i, j):
        price = charge(count, 0) + 2
        for k in range(count):
            price += (
                charge(k, count)
                + charge(index, k)
                + charge(value, index - k)
                + charge(k, 1)
                + 6
            )
            value *= index - k
            obs.scale(axis, i, j, k, value)
            assert bits(value) <= input_bits + (k + 1) * bits(width)
        price += charge(count, count) + 1
        assert price <= falling_budget(width, input_bits, count)
        return value, price

    result = 0
    price = control_cost(request, csharp) + 1
    if reduced:
        result, initialization = normal(0)
        price += initialization
    for i, row in enumerate(matrix):
        if csharp and i < dx:
            continue
        obs.row(i)
        if i < dx:
            continue
        for j, coefficient in enumerate(row):
            if csharp and j < dy:
                continue
            obs.cell(i, j, coefficient)
            if j < dy or coefficient == 0:
                continue
            obs.select(i, j, coefficient)
            scaled, first = falling(coefficient, i, dx, rows, h, "x", i, j)
            scaled, second = falling(
                scaled, j, dy, columns, h + dx * bits(rows), "y", i, j
            )
            px, xp = power(x, i - dx)
            assert xp <= power_budget(p, request["xBits"], bits(rows))
            if reduced:
                py, yp = power(y, j - dy)
                product, cp = operation(px, py)
                scalar, cn = normal(scaled)
                term, cw = operation(scalar, product)
                core = cp + cn + cw
            else:
                intermediate = obs.raw_product(scaled, px, "left")
                py, yp = power(y, j - dy)
                term = obs.raw_product(intermediate, py, "term")
                core = charge(scaled, px) + charge(intermediate, py) + 2
            assert yp <= power_budget(p, request["yBits"], bits(columns))
            monomial_price = (
                first + second + xp + yp + core + charge(i, dx) + charge(j, dy) + 6
            )
            assert monomial_price <= term_budget(request)
            price += monomial_price
            if reduced:
                result, added = operation(result, term, True)
            else:
                added = charge(result, term) + 2
                result += term
            price += added
            obs.sum(result)
            total_bits = (
                h
                + dx * bits(rows)
                + dy * bits(columns)
                + 2 * bits(p)
                + bits(rows * columns + 1)
            )
            assert bits(result) <= total_bits
    if not reduced:
        result, final = normal(result)
        price += final
    assert 0 <= result < p and price <= full_budget(request)
    totals.update(
        calls=1,
        rows=len(obs.rows),
        inspectedCells=len(obs.cells),
        selectedTerms=len(obs.selected),
        fallingProducts=len(obs.scales),
        accumulatedSums=len(obs.sums),
        normalizations=len(obs.normalizations),
        powerCalls=len(obs.powers),
        powerRounds=sum(len(a["rounds"]) for a in obs.powers),
        updates=sum(len(a["updates"]) for a in obs.powers),
        unusedFinalSquares=sum(bool(a["rounds"]) for a in obs.powers),
        rawProducts=len(obs.raw_products),
        generatedWork=price,
        originalInputAllowance=full_budget(request),
    )
    return dict(value=str(result), trace=obs.trace())


def derivative_reference(request):
    polynomial = {
        (i, j): c
        for i, row in enumerate(request["coefficients"])
        for j, c in enumerate(row)
        if c
    }
    for axis, count in ((0, request["dx"]), (1, request["dy"])):
        for _ in range(count):
            if not polynomial:
                break
            derivative = {}
            for degrees, coefficient in polynomial.items():
                if degrees[axis]:
                    target = tuple(
                        degree - (k == axis) for k, degree in enumerate(degrees)
                    )
                    derivative[target] = (
                        derivative.get(target, 0) + degrees[axis] * coefficient
                    )
            polynomial = derivative
    x, y, p = (request[k] for k in ("x", "y", "p"))
    return sum(c * pow(x, i, p) * pow(y, j, p) for (i, j), c in polynomial.items()) % p


def request(matrix, p, x, y, dx, dy, reduced, label, width=None, coefficient_bits=None):
    actual_width = max(map(len, matrix), default=0)
    actual_bits = max((bits(c) for row in matrix for c in row), default=0)
    width = actual_width if width is None else width
    coefficient_bits = actual_bits if coefficient_bits is None else coefficient_bits
    assert actual_width <= width and actual_bits <= coefficient_bits
    return dict(
        coefficients=[list(row) for row in matrix],
        p=p,
        x=x,
        y=y,
        dx=dx,
        dy=dy,
        reduced=reduced,
        label=label,
        width=width,
        coefficientBits=coefficient_bits,
        xBits=bits(x),
        yBits=bits(y),
    )


def cases():
    result = []
    for p in (1, 2, 3, 4, 9, 101):
        matrices = (
            [],
            [[]],
            [[], [], []],
            [[0, 1, -2], [], [3, 0, 5]],
            [[], [0, -1], [], [7, 0, 0, 9]],
            [[p, -2 * p, 0], [-p, 0, 3 * p]],
        )
        for m, matrix in enumerate(matrices):
            for dx in range(5):
                for dy in range(5):
                    x, y = (0, 0) if (dx + dy) % 3 == 0 else (-3 * p - 1, 2 * p + 5)
                    for reduced in (False, True):
                        result.append(
                            request(
                                matrix,
                                p,
                                x,
                                y,
                                dx,
                                dy,
                                reduced,
                                f"grid-{p}-{m}-{dx}-{dy}",
                            )
                        )
    rng = random.Random(0x454C4B494553)
    moduli = (1, 2, 3, 4, 6, 9, 101, 121, 65537, 2**127 - 1, 3 * (2**89 - 1))
    for n in range(96):
        p = moduli[n % len(moduli)]
        matrix = []
        for _ in range(rng.randrange(10)):
            row = []
            for _ in range(rng.randrange(10)):
                c = rng.getrandbits(rng.choice((0, 1, 8, 127, 257, 1024)))
                row.append(c * rng.choice((-p, -1, 0, 1, p)))
            matrix.append(row)
        dx, dy = rng.choice((0, 1, 2, 3, 7, 12)), rng.choice((0, 1, 2, 3, 7, 12))
        x, y = -rng.getrandbits(511), rng.getrandbits(513)
        for reduced in (False, True):
            result.append(request(matrix, p, x, y, dx, dy, reduced, f"signed-{n}"))

    import check_sea_eta_newton_composition as core

    from Python.Set8.eta_modular import eta_modular_relation

    for ell in (3, 5, 7, 11, 13, 17, 19):
        for verification in (0, 2):
            for modulus in (None, 101):
                prepared = core.preparation(ell, verification, modulus, False)[0]
                _, _, incoming, basis = core.original_bounds(ell, prepared, modulus)
                v = prepared["v"]
                bound = (
                    incoming + (v + 1) * (basis + 1)
                    if modulus is None
                    else max(incoming, bits(modulus))
                )
                for order in ("series", "polynomial"):
                    relation = eta_modular_relation(
                        ell,
                        modulus=modulus,
                        verification_terms=verification,
                        newton_order=order,
                    )
                    for dx, dy in (
                        (0, 0),
                        (1, 0),
                        (0, 1),
                        (1, 1),
                        (2, 0),
                        (0, 2),
                        (3, 0),
                        (2, 1),
                    ):
                        for reduced in (False, True):
                            item = request(
                                relation.coefficients,
                                101,
                                -103,
                                207,
                                dx,
                                dy,
                                reduced,
                                f"eta-{ell}-{verification}-{modulus}-{order}-{dx}-{dy}",
                                v + 1,
                                bound,
                            )
                            item["genuineEta"] = True
                            item["genuineLevel"] = ell
                            item["verification"] = verification
                            result.append(item)
    return result


def native_results(requests):
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "Program.cs").write_text(csharp_source(), encoding="utf8", newline="\n")
    project = WORK / "Mathematics.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>'
        "<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings>"
        "<Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation>"
        "</PropertyGroup></Project>\n",
        encoding="utf8",
        newline="\n",
    )
    (WORK / "NuGet.Config").write_text(
        "<configuration><packageSources><clear/></packageSources></configuration>\n",
        encoding="utf8",
        newline="\n",
    )
    environment = os.environ | dict(
        DOTNET_CLI_HOME=str(WORK / ".dotnet"),
        DOTNET_CLI_TELEMETRY_OPTOUT="1",
        DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1",
        DOTNET_GENERATE_ASPNET_CERTIFICATE="false",
        DOTNET_ADD_GLOBAL_TOOLS_TO_PATH="false",
        NUGET_PACKAGES=str(WORK / ".nuget"),
        NUGET_HTTP_CACHE_PATH=str(WORK / ".nuget-http"),
        MSBUILDDISABLENODEREUSE="1",
    )
    restored = subprocess.run(
        [
            "dotnet",
            "restore",
            str(project),
            "--configfile",
            str(WORK / "NuGet.Config"),
            "--disable-parallel",
            "--nologo",
            "-v",
            "quiet",
            "-p:NuGetAudit=false",
        ],
        cwd=WORK,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf8",
    )
    (WORK / "restore.log").write_text(
        restored.stdout + restored.stderr, encoding="utf8"
    )
    assert restored.returncode == 0, (restored.stdout + restored.stderr)[-6000:]
    built = subprocess.run(
        [
            "dotnet",
            "build",
            str(project),
            "-c",
            "Release",
            "--nologo",
            "--no-restore",
            "-v",
            "quiet",
            "-p:UseSharedCompilation=false",
            "-nodeReuse:false",
        ],
        cwd=WORK,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf8",
    )
    (WORK / "build.log").write_text(built.stdout + built.stderr, encoding="utf8")
    assert built.returncode == 0, (built.stdout + built.stderr)[-6000:]
    encoded = []
    for r in requests:
        native = r | {k: str(r[k]) for k in ("p", "x", "y")}
        native["coefficients"] = [[str(c) for c in row] for row in r["coefficients"]]
        encoded.append(json.dumps(native))
    program = WORK / "bin/Release/net10.0/Mathematics.dll"
    run = subprocess.run(
        ["dotnet", str(program)],
        input="\n".join(encoded) + "\n",
        cwd=WORK,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf8",
    )
    (WORK / "native.stderr.log").write_text(run.stderr, encoding="utf8")
    assert run.returncode == 0, run.stderr[-4000:]
    values = [json.loads(line) for line in run.stdout.splitlines()]
    assert len(values) == len(requests)
    return values


def same(actual, expected, where, path=()):
    if actual == expected:
        return
    if isinstance(expected, dict):
        assert actual.keys() == expected.keys(), (where, path, "keys")
        for key in expected:
            same(actual[key], expected[key], where, path + (key,))
    elif isinstance(expected, list):
        assert len(actual) == len(expected), (where, path, len(actual), len(expected))
        for i, (a, b) in enumerate(zip(actual, expected, strict=True)):
            same(a, b, where, path + (i,))
    else:
        raise AssertionError((where, path, actual, expected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    if args.preflight:
        requests = [
            request(
                [[9, -18, 0], [], [27, 1, -2]], 9, -11, 0, dx, dy, reduced, "preflight"
            )
            for reduced in (False, True)
            for dx, dy in ((0, 0), (1, 1), (2, 0), (0, 2), (5, 7))
        ]
        for r, cs in zip(requests, native_results(requests), strict=True):
            same(
                cs,
                expected(r, True, Counter()),
                ("csharp", r["dx"], r["dy"], r["reduced"]),
            )
            same(
                python_actual(r),
                expected(r, False, Counter()),
                ("python", r["dx"], r["dy"], r["reduced"]),
            )
            assert int(cs["value"]) == derivative_reference(r)
        print("PASS 10 literal-source preflight cases per host")
        return
    import check_sea_eta_newton_composition as core

    component_name = "docs/benchmarks/sea-eta-generator-checks.json"
    component = json.loads((ROOT / component_name).read_text(encoding="utf8"))
    assert component["passed"] and component["pureMathematicsOnly"]
    assert all(
        sha256((ROOT / n).read_bytes()).hexdigest() == h
        for n, h in component["sourceSha256"].items()
    )
    sources = tuple(
        dict.fromkeys(
            ("scripts/check_sea_elkies_partials.py", component_name)
            + HOST_SOURCES
            + core.SOURCES
            + tuple(f"lean/{m}.lean" for m in MODULES)
        )
    )
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in sources}
    requests = cases()
    csharp = native_results(requests)
    totals = {"python": Counter(), "csharp": Counter()}
    replay = sha256()
    paired = {}
    genuine = {}
    for r, cs in zip(requests, csharp, strict=True):
        py = python_actual(r)
        reference = str(derivative_reference(r))
        for host, actual, flag in (("python", py, False), ("csharp", cs, True)):
            model = expected(r, flag, totals[host])
            same(actual, model, (host, r["label"], r["reduced"]))
            assert actual["value"] == reference
        assert py["value"] == cs["value"]
        key = r["label"]
        if key in paired:
            assert paired[key] == py["value"]
        paired[key] = py["value"]
        if r.get("genuineEta"):
            identity = (r["genuineLevel"], r["verification"], r["dx"], r["dy"])
            if identity in genuine:
                assert genuine[identity] == py["value"]
            genuine[identity] = py["value"]
        replay.update(json.dumps([r, py, cs], sort_keys=True).encode())
    assert pins == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in sources}
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(requests),
        genuineEtaCallsPerHost=sum(bool(r.get("genuineEta")) for r in requests),
        totals=totals,
        sourceSha256=pins,
        componentReceipt=component_name,
        replaySha256=replay.hexdigest(),
        scope="Four literal raw/generic scalar-field partial routes. All ordered row/cell visits, selected monomials, falling-factor prefixes, power rounds/updates/squares including the unused last square, normalization operands, raw products and accumulation prefixes match. Independent repeated polynomial differentiation checks every result, including positive/composite moduli, sparse and empty rows, zero-reducing nonzero coefficients, excessive orders and signed large inputs. Genuine eta matrices have original-generator parameter bounds and both recovery orders. Prices are mathematical arithmetic/control/container units, not wall-clock measurements. Quotient/tangent operation-body prices, target construction and complete Elkies/SEA costs remain open.",
    )
    path = ROOT / "docs/benchmarks/sea-elkies-partial-checks.json"
    old = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in old.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS complete scalar partials; {len(requests)} calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
