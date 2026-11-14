"""Emit ordinary Lean proofs for the fixed batch-B cost definitions.

Only a small polynomial grammar is accepted. This script is not trusted:
Lean checks every inequality against the original definition. Constants
and degrees are computed before inputs and appear literally in headers.
"""
from __future__ import annotations

import ast
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
PREFIX = 'Cryptopals.CurveArithmeticPowerModel.'
HELPERS = {
    'SEACrtOrderingWork.administration': ['limit'],
    'SEAObservationCacheReadWork.administration': ['capacity'],
    'SchoofCoefficientBitBudget.coefficientBits': ['leftLength', 'rightLength', 'leftBits', 'rightBits'],
    'SchoofCurveGuardWork.height': ['inputHeight', 'fieldHeight'],
}


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def declaration(module: str, name: str) -> tuple[Path, str, str]:
    path = ROOT / 'lean' / (module + '.lean')
    assert path.is_file(), module
    text = path.read_text(encoding='utf8')
    match = re.search(r'^def ' + re.escape(name) +
        r'\b(.*?)\s*:\s*Nat\s*:=\s*(.*?)(?=^\s*$|^theorem |^end |^def |\Z)', text, re.M | re.S)
    assert match, (module, name)
    return path, match[1].strip(), match[2].strip()


def expanded(module: str, body: str) -> str:
    for qualified, parameters in HELPERS.items():
        owner, method = qualified.rsplit('.', 1)
        choices = [re.escape(qualified)]
        if owner == module:
            choices.append(re.escape(method))
        pattern = r'\b(?:' + '|'.join(choices) + ')' + ''.join(r'\s+(\w+)' for _ in parameters)

        def replace(match):
            _, _, value = declaration(owner, method)
            actual = dict(zip(parameters, match.groups(), strict=True))
            return '(' + re.sub(r'\b\w+\b', lambda token: actual.get(token[0], token[0]), value) + ')'

        body = re.sub(pattern, replace, body)
    while body.startswith('let '):
        match = re.fullmatch(r'let\s+(\w+)\s*:=\s*([^\n]+)\n(.*)', body, re.S)
        assert match, body
        variable, value, later = match.groups()
        body = re.sub(r'\b' + re.escape(variable) + r'\b', '(' + value + ')', later.strip())
    body = re.sub(r'Nat\.size\s+(\w+)', r'\1.size', body)
    # The one Boolean dispatch in this fixed source set is retained exactly.
    if 'if preselected then' in body:
        before, rest = body.split('if preselected then', 1)
        first, second = rest.split('else', 1)
        body = before + '(' + first.strip() + ' if preselected else ' + second.strip() + ')'
    return body.replace('^', '**').replace('\n', ' ')


def render(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and type(node.value) is int and node.value >= 0:
        return str(node.value)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and node.attr in ('size', 'natAbs'):
        return '(' + render(node.value) + ').' + node.attr
    if isinstance(node, ast.BinOp) and type(node.op) in (ast.Add, ast.Mult, ast.Pow, ast.Sub, ast.Div):
        operation = {ast.Add: '+', ast.Mult: '*', ast.Pow: '^', ast.Sub: '-', ast.Div: '/'}[type(node.op)]
        return '(' + render(node.left) + operation + render(node.right) + ')'
    if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Name):
        return '(if ' + render(node.test) + ' then ' + render(node.body) + ' else ' + render(node.orelse) + ')'
    raise ValueError(('Unsupported arithmetic grammar', ast.dump(node)))


def bare_names(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, ast.Attribute):
        return set()
    if isinstance(node, ast.IfExp):
        return bare_names(node.body) | bare_names(node.orelse)
    return set().union(*(bare_names(child) for child in ast.iter_child_nodes(node)))


def value_derivable(node: ast.AST, bare: set[str]) -> bool:
    if isinstance(node, ast.Constant):
        return type(node.value) is int
    if isinstance(node, ast.Name):
        return node.id in bare
    if isinstance(node, ast.BinOp):
        return value_derivable(node.left, bare) and value_derivable(node.right, bare)
    return False


def operands(node: ast.AST, bare: set[str]) -> dict[str, ast.AST]:
    if isinstance(node, ast.Name):
        return {render(node): node}
    if isinstance(node, ast.Attribute):
        assert node.attr == 'size', ast.dump(node)
        if value_derivable(node.value, bare):
            return operands(node.value, bare)
        return {render(node): node}
    children = (node.body, node.orelse) if isinstance(node, ast.IfExp) else ast.iter_child_nodes(node)
    result = {}
    for child in children:
        result.update(operands(child, bare))
    return result


class Proof:
    def __init__(self, node: ast.AST, bare: set[str]):
        self.bare = bare
        self.atoms = sorted(operands(node, bare))
        self.hypotheses = {atom: 'operand' + str(index) for index, atom in enumerate(self.atoms)}
        self.lines: list[str] = []
        self.cache: dict[str, tuple[str, int, int]] = {}

    def derive(self, node: ast.AST) -> tuple[str, int, int]:
        value = render(node)
        if value in self.cache:
            return self.cache[value]
        if value in self.hypotheses:
            coefficient, degree = 1, 1
            term = self.hypotheses[value] + '.trans (size_bound size)'
        elif isinstance(node, ast.Constant):
            coefficient, degree = node.value, 0
            term = f'constant_bound size {coefficient}'
        elif isinstance(node, ast.Attribute) and node.attr == 'size':
            proof, coefficient, degree = self.derive(node.value)
            term = f'bit_size {render(node.value)} size {coefficient} {degree} {proof}'
        elif isinstance(node, ast.BinOp):
            first, a, d = self.derive(node.left)
            left, right = render(node.left), render(node.right)
            if isinstance(node.op, ast.Pow):
                assert isinstance(node.right, ast.Constant) and type(node.right.value) is int
                exponent = node.right.value
                coefficient, degree = a ** exponent, d * exponent
                term = f'power {left} size {a} {d} {exponent} {first}'
            elif isinstance(node.op, (ast.Sub, ast.Div)):
                coefficient, degree = a, d
                rule = 'subtract' if isinstance(node.op, ast.Sub) else 'divide'
                term = f'{rule} {left} {right} size {a} {d} {first}'
            else:
                second, b, e = self.derive(node.right)
                if isinstance(node.op, ast.Add):
                    coefficient, degree, rule = a + b, max(d, e), 'add'
                elif isinstance(node.op, ast.Mult):
                    coefficient, degree, rule = a * b, d + e, 'multiply'
                else:
                    raise ValueError(ast.dump(node))
                term = f'{rule} {left} {right} size {a} {b} {d} {e} {first} {second}'
        elif isinstance(node, ast.IfExp):
            first, a, d = self.derive(node.body)
            second, b, e = self.derive(node.orelse)
            coefficient, degree = max(a, b), max(d, e)
            left, right = render(node.body), render(node.orelse)
            first = f'(weaken {left} size {a} {d} {coefficient} {degree} {first} (by decide) (by decide))'
            second = f'(weaken {right} size {b} {e} {coefficient} {degree} {second} (by decide) (by decide))'
            term = f'choose ({render(node.test)} = true) {left} {right} size {coefficient} {degree} {first} {second}'
        else:
            raise ValueError(ast.dump(node))
        name = 'bound' + str(len(self.lines))
        self.lines.append(f'  have {name} : Bounded {value} size {coefficient} {degree} := {term}')
        self.cache[value] = name, coefficient, degree
        return name, coefficient, degree


def snake(value: str) -> str:
    return re.sub(r'(?<!^)(?=[A-Z])', '_', value).lower()


def group_for(module: str) -> str:
    if module.startswith(('Schoof', 'Euclidean', 'ManualSquareRoot', 'PythonSquareRoot', 'CurveAuxiliary')):
        return 'CurveArithmeticClassicalControls'
    if module.startswith(('SEAEntry', 'SEAGroup', 'SEAPoint', 'SEAAdditional', 'SEAMatch', 'SEASingle')):
        return 'CurveArithmeticEntryControls'
    return 'CurveArithmeticControllerControls'


def main():
    mode = sys.argv[1]
    assert mode in ('write', 'verify')
    frontier = json.loads((WORK / 'arithmetic-primitive-frontier.json').read_text(encoding='utf8'))
    targets = frontier['candidateWorkBatches']['B']
    assert len(targets) == len(set(targets)) == 64
    groups, mappings = {}, []
    for full in targets:
        owner, method = full.removeprefix('Cryptopals.').rsplit('.', 1)
        source, signature, body = declaration(owner, method)
        parameters = [(name, kind) for names, kind in
            re.findall(r'\(([^():]+)\s*:\s*(Nat|Int|Bool)\)', signature) for name in names.split()]
        assert parameters and len(parameters) == len({name for name, _ in parameters})
        node = ast.parse(expanded(owner, body), mode='eval').body
        render(node)  # Reject unsupported grammar before writing any source.
        bare = bare_names(node)
        assert bare <= {name for name, kind in parameters if kind == 'Nat'}
        proof = Proof(node, bare)
        last, coefficient, degree = proof.derive(node)
        group = group_for(owner)
        short = re.sub(r'^(Schoof|SEA|Curve)', '', owner)
        short = re.sub(r'(Work|Program)$', '', short)
        name = snake(short) + '_' + snake(method) + '_bound'
        original = ' '.join(name for name, _ in parameters)
        hypotheses = ''.join(f' ({proof.hypotheses[atom]} : {atom} ≤ size)' for atom in proof.atoms)
        header = f'theorem {name} {signature} (size : Nat){hypotheses} :\n    {owner}.{method} {original} ≤ {coefficient}*(size+1)^{degree} := by\n'
        text = header + '\n'.join(proof.lines) + '\n  exact ' + last + '\n'
        imports, texts = groups.setdefault(group, (set(), []))
        imports.add(owner)
        texts.append(text)
        mappings.append(dict(target=full, source=source.relative_to(ROOT).as_posix(),
            sourceSha256=digest(source), theorem='Cryptopals.' + group + '.' + name,
            coefficient=coefficient, degree=degree, operandBounds=proof.atoms,
            module=group, sourceDefinitionHeader=signature))
    generated = {}
    for group, (imports, texts) in groups.items():
        path = ROOT / 'lean' / (group + '.lean')
        text = '\n'.join('import ' + module for module in ['CurveArithmeticPowerModel', *sorted(imports)])
        text += '\n\nset_option autoImplicit false\nset_option Elab.async false\n\n'
        text += '/-! Uniform source-specific control-price conversions. Generated proof terms\nare checked against the original definitions; no execution or sampling. -/\n'
        text += 'namespace Cryptopals.' + group + '\n\nopen CurveArithmeticPowerModel\n\n'
        text += '\n'.join(texts) + '\nend Cryptopals.' + group + '\n'
        if mode == 'write':
            path.write_text(text, encoding='utf8')
        else:
            assert path.read_text(encoding='utf8') == text, path
        generated[path.relative_to(ROOT).as_posix()] = digest(path)
    result = dict(targetBatch='B', targets=len(targets), mappings=mappings,
        sourceSha256=generated,
        generatorSha256=digest(Path(__file__).resolve()),
        interpretation='Generated source manifest, not proof acceptance. Each exact theorem must compile and pass a literal-name standard-axiom audit. Theorem headers contain fixed input-independent coefficients/degrees; original source-definition equality is checked by the Lean kernel. Operand bounds remain explicit and require the later original-input size profile.')
    path = WORK / 'arithmetic-control-b-model-map.json'
    if mode == 'write':
        path.write_text(json.dumps(result, indent=2) + '\n', encoding='utf8')
    else:
        assert json.loads(path.read_text(encoding='utf8')) == result
    print(json.dumps(dict(written=mode == 'write', verified=mode == 'verify',
        targets=len(targets), modules={group: len(texts) for group, (_, texts) in groups.items()})))


if __name__ == '__main__':
    main()
