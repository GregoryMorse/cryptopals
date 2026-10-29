"""Read the arithmetic expressions of the two classic eta target bodies."""

from __future__ import annotations

import ast
import copy
import re

from _common import ROOT


def split_top(text: str, separator: str = ",") -> list[str]:
    depth = 0
    start = 0
    parts = []
    for index, char in enumerate(text):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == separator and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    parts.append(text[start:].strip())
    return parts


def enclosed(text: str, start: int, opening: str = "{", closing: str = "}"):
    assert text[start] == opening
    depth = 1
    for index in range(start + 1, len(text)):
        depth += text[index] == opening
        depth -= text[index] == closing
        if depth == 0:
            return text[start + 1 : index], index + 1
    raise AssertionError("Unclosed source expression")


def csharp_expression(text: str):
    text = re.sub(r"\((?:BigInteger|int)\)\s*", "", text)
    return ast.parse(text.strip(), mode="eval").body


def declarations(text: str):
    pattern = r"BigInteger\??\s+(\w+)\s*=([^;]+);"
    for match in re.finditer(pattern, text):
        fragments = [match[1] + "=" + match[2]]
        for fragment in split_top(fragments[0]):
            name, expression = fragment.split("=", 1)
            yield name.strip(), csharp_expression(expression)


def python_assignments(statements):
    for statement in statements:
        if not isinstance(statement, ast.Assign):
            continue
        target = statement.targets[0]
        if isinstance(target, ast.Tuple):
            if all(isinstance(value, ast.Name) for value in target.elts):
                names = [value.id for value in target.elts]
                if names == ["ell", "s"]:
                    continue
                assert isinstance(statement.value, ast.Tuple)
                yield from zip(names, statement.value.elts, strict=True)
        else:
            assert isinstance(target, ast.Name)
            yield target.id, statement.value


class Builder:
    def __init__(self):
        self.bindings = dict(a=0, b=1, g=2)
        self.next = 3
        self.code = []

    def branch(self):
        result = copy.deepcopy(self)
        result.code = []
        return result

    def emit(self, operation, left=0, right=0, payload=None):
        index = self.next
        self.next += 1
        self.code.append(
            dict(operation=operation, left=left, right=right, payload=payload)
        )
        return index

    @staticmethod
    def parameter(node, *, signed=False):
        if isinstance(node, ast.Constant):
            assert isinstance(node.value, int) and (signed or node.value >= 0)
            return str(node.value)
        if isinstance(node, ast.Name) and node.id in ("ell", "s"):
            return f"({node.id} : Int)" if signed else node.id
        if signed and isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return f"(-{Builder.parameter(node.operand, signed=True)})"
        raise AssertionError(ast.dump(node))

    def expression(self, node):
        if isinstance(node, ast.Constant):
            return self.emit("constant", payload=self.parameter(node, signed=True))
        if isinstance(node, ast.Name):
            if node.id in self.bindings:
                return self.bindings[node.id]
            return self.emit("constant", payload=self.parameter(node, signed=True))
        if isinstance(node, ast.Attribute):
            assert isinstance(node.value, ast.Name) and node.attr == "Value"
            return self.bindings[node.value.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            if isinstance(node.operand, ast.Constant) or (
                isinstance(node.operand, ast.Name) and node.operand.id in ("ell", "s")
            ):
                return self.emit("constant", payload=self.parameter(node, signed=True))
            return self.emit("neg", self.expression(node.operand))
        if isinstance(node, ast.BinOp):
            left = self.expression(node.left)
            if isinstance(node.op, ast.Mod):
                assert isinstance(node.right, ast.Name) and node.right.id == "p"
                return self.emit("normalize", left)
            if isinstance(node.op, ast.Pow):
                return self.emit(
                    "integerPower", left, payload=self.parameter(node.right)
                )
            names = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul"}
            assert type(node.op) in names, ast.dump(node)
            return self.emit(names[type(node.op)], left, self.expression(node.right))
        if isinstance(node, ast.Call):
            assert isinstance(node.func, ast.Name), ast.dump(node)
            name = node.func.id.lower()
            if name in ("inv", "m"):
                assert len(node.args) == 1
                return self.emit(
                    "inverse" if name == "inv" else "normalize",
                    self.expression(node.args[0]),
                )
            if name == "power":
                base, exponent = node.args
                left = self.expression(base)
                if isinstance(exponent, ast.BinOp) and isinstance(
                    exponent.op, (ast.FloorDiv, ast.Div)
                ):
                    assert (
                        isinstance(exponent.left, ast.Constant)
                        and exponent.left.value == 12
                    )
                    return self.emit(
                        "quotientPower", left, payload=self.parameter(exponent.right)
                    )
                return self.emit("modularPower", left, payload=self.parameter(exponent))
            if name in ("_partial", "partial"):
                relation, x, y, p, dx, dy = node.args
                assert isinstance(relation, ast.Name) and relation.id == "relation"
                assert isinstance(p, ast.Name) and p.id == "p"
                return self.emit(
                    "partialDerivative",
                    self.expression(x),
                    self.expression(y),
                    [self.parameter(dx), self.parameter(dy)],
                )
        raise AssertionError(ast.dump(node))

    def assign(self, assignments):
        for name, expression in assignments:
            self.bindings[name] = self.expression(expression)

    def stage(self, start, outputs):
        return dict(
            start=start,
            next=self.next,
            code=copy.deepcopy(self.code),
            outputs=outputs,
            bindings=self.bindings.copy(),
        )


def python_stages():
    source = (ROOT / "Python/Set8/sea_elkies.py").read_text(encoding="utf8")
    function = next(
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == "_isogenous_curves"
    )
    branch = next(
        index for index, node in enumerate(function.body) if isinstance(node, ast.If)
    )
    common = Builder()
    common.assign(python_assignments(function.body[:branch]))
    stages = {"prepare": common.stage(3, common.bindings.copy())}
    exception = function.body[branch]
    root_index = next(
        index
        for index, node in enumerate(exception.body)
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "root"
    )
    before = common.branch()
    before.assign(python_assignments(exception.body[:root_index]))
    call = exception.body[root_index].value
    assert (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "square_root_manual"
    )
    argument = before.expression(call.args[0])
    stages["exceptional"] = before.stage(common.next, dict(rootArgument=argument))
    after = before.branch()
    after.bindings["root"] = after.next
    after.next += 1
    after.assign(python_assignments(exception.body[root_index + 1 :]))
    loop = next(node for node in exception.body if isinstance(node, ast.For))
    assert isinstance(loop.iter, ast.Call) and isinstance(loop.iter.args[0], ast.Set)
    plus, minus = [after.expression(node) for node in loop.iter.args[0].elts]
    stages["signs"] = after.stage(
        before.next + 1,
        dict(a=after.bindings["a_l"], plus=plus, minus=minus, root=before.next),
    )
    regular = common.branch()
    regular.assign(python_assignments(function.body[branch + 1 :]))
    yielded = next(
        node.value.value
        for node in function.body[branch + 1 :]
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Yield)
    )
    assert isinstance(yielded, ast.Tuple)
    outputs = dict(
        zip(
            ("a", "b", "sum"),
            [regular.expression(node) for node in yielded.elts],
            strict=True,
        )
    )
    stages["regular"] = regular.stage(common.next, outputs)
    return stages


def csharp_stages():
    source = (ROOT / "CSharp/Set8/SeaElkies.cs").read_text(encoding="utf8")
    source = re.sub(r"//[^\n]*", "", source)
    body, _ = enclosed(source, source.index("{", source.index(" IsogenousCurves(")))
    body = body[body.index("BigInteger e4 =") :]
    index = body.index("if (dj.IsZero)")
    exceptional, end = enclosed(body, body.index("{", index))
    common = Builder()
    common.assign(declarations(body[:index]))
    stages = {"prepare": common.stage(3, common.bindings.copy())}
    before = common.branch()
    root = None
    after_assignments = []
    for name, expression in declarations(exceptional):
        if name == "root":
            root = expression
        elif root is None:
            before.assign([(name, expression)])
        else:
            after_assignments.append((name, expression))
    assert isinstance(root, ast.Call) and isinstance(root.func, ast.Attribute)
    assert root.func.attr == "SquareRootManual"
    argument = before.expression(root.args[0])
    stages["exceptional"] = before.stage(common.next, dict(rootArgument=argument))
    after = before.branch()
    after.bindings["root"] = after.next
    after.next += 1
    after.assign(after_assignments)
    pair_start = exceptional.index("{", exceptional.index("new[]"))
    pair, _ = enclosed(exceptional, pair_start)
    plus, minus = [
        after.expression(csharp_expression(text)) for text in split_top(pair)
    ]
    stages["signs"] = after.stage(
        before.next + 1,
        dict(a=after.bindings["aL"], plus=plus, minus=minus, root=before.next),
    )
    regular = common.branch()
    regular.assign(declarations(body[end:]))
    result_start = body.index("(", body.index("yield return", end))
    result, _ = enclosed(body, result_start, "(", ")")
    values = [regular.expression(csharp_expression(text)) for text in split_top(result)]
    stages["regular"] = regular.stage(
        common.next, dict(zip(("a", "b", "sum"), values, strict=True))
    )
    return stages


def source_stages():
    return dict(python=python_stages(), csharp=csharp_stages())
