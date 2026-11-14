"""Generate batch-C polynomial certificates, resolving helpers from the pinned definition graph.

The parser accepts only explicit natural arithmetic; Lean checks every
expanded formula against the actual target definition. No theorem is
accepted merely because this generation/manifest step succeeded.
"""
from __future__ import annotations

import ast
from copy import deepcopy
import json
from pathlib import Path
import re
import sys

import generate_arithmetic_control_b as rules

ROOT, WORK = rules.ROOT, rules.WORK
GRAPH = {row['name']: row for row in json.loads(
    (WORK / 'arithmetic-price-inventory.json').read_text(encoding='utf8'))['definitions']}
HELPER_CACHE = {}
USED_SOURCES = {}


def parsed_declaration(full):
    owner, name = full.removeprefix('Cryptopals.').rsplit('.', 1)
    path, signature, body = rules.declaration(owner, name)
    USED_SOURCES[path.relative_to(ROOT).as_posix()] = rules.digest(path)
    parameters = [(name, kind) for names, kind in
        re.findall(r'\(([^():]+)\s*:\s*(Nat|Int|Bool)\)', signature) for name in names.split()]
    assert parameters and all(kind == 'Nat' for _, kind in parameters), full
    return signature, parameters, body


class Substitute(ast.NodeTransformer):
    def __init__(self, replacements):
        self.replacements = replacements

    def visit_Name(self, node):
        return deepcopy(self.replacements.get(node.id, node))


class Parser:
    def __init__(self, full, parameters, text):
        self.full = full
        self.parameters = {name for name, _ in parameters}
        pattern = r'\d+|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|\.[A-Za-z_]\w*|[()+*/^:\-]'
        self.tokens = re.findall(pattern, text)
        assert ''.join(self.tokens) == re.sub(r'\s+', '', text), (full, text)
        self.position = 0

    def peek(self):
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self):
        token = self.peek()
        assert token is not None, self.full
        self.position += 1
        return token

    def expression(self, minimum=0):
        result = self.atom()
        precedence = {'+': 10, '-': 10, '*': 20, '/': 20, '^': 30}
        operators = {'+': ast.Add, '-': ast.Sub, '*': ast.Mult, '/': ast.Div, '^': ast.Pow}
        while self.peek() in precedence and precedence[self.peek()] >= minimum:
            operator = self.take()
            right = self.expression(precedence[operator] + (0 if operator == '^' else 1))
            result = ast.BinOp(left=result, op=operators[operator](), right=right)
        return result

    def resolve(self, identifier):
        calls = GRAPH[self.full]['directProjectCalls']
        matches = [full for full in calls if full == 'Cryptopals.' + identifier or
                   full.removeprefix('Cryptopals.').endswith('.' + identifier)]
        assert len(matches) == 1, (self.full, identifier, matches)
        return matches[0]

    def atom(self):
        token = self.take()
        if token == '(':
            result = self.expression()
            if self.peek() == ':':
                self.take()
                assert self.take() == 'Nat', self.full
            assert self.take() == ')', self.full
        elif token.isdigit():
            result = ast.Constant(value=int(token))
        elif token == 'Nat.size':
            result = ast.Attribute(value=self.atom(), attr='size', ctx=ast.Load())
        elif token.split('.')[0] in self.parameters:
            parts = token.split('.')
            result = ast.Name(id=parts[0], ctx=ast.Load())
            for attribute in parts[1:]:
                assert attribute == 'size', (self.full, token)
                result = ast.Attribute(value=result, attr=attribute, ctx=ast.Load())
        else:
            target = self.resolve(token)
            parameters, body = helper(target)
            arguments = [self.atom() for _ in parameters]
            result = Substitute(dict(zip(parameters, arguments, strict=True))).visit(deepcopy(body))
        while self.peek() == '.size':
            self.take()
            result = ast.Attribute(value=result, attr='size', ctx=ast.Load())
        return result

    def finish(self):
        result = self.expression()
        assert self.peek() is None, (self.full, self.tokens[self.position:])
        return result


def helper(full):
    if full in HELPER_CACHE:
        return HELPER_CACHE[full]
    _, parameters, body = parsed_declaration(full)
    assert not body.startswith('let '), ('Unsupported helper let', full)
    expression = Parser(full, parameters, body).finish()
    HELPER_CACHE[full] = [name for name, _ in parameters], expression
    return HELPER_CACHE[full]


def group_for(owner):
    if owner.startswith(('CurveGenerator', 'SEAEta', 'SEACoefficient', 'SEASeries')):
        return 'CurveArithmeticGeneratorControls'
    if owner.startswith('SEAAtkin'):
        return 'CurveArithmeticAtkinControls'
    return 'CurveArithmeticElkiesControls'


def main():
    mode = sys.argv[1]
    assert mode in ('write', 'verify')
    frontier = json.loads((WORK / 'arithmetic-primitive-frontier.json').read_text(encoding='utf8'))
    targets = frontier['candidateWorkBatches']['C']
    assert len(targets) == len(set(targets)) == 73
    groups, mappings = {}, []
    for full in targets:
        owner, method = full.removeprefix('Cryptopals.').rsplit('.', 1)
        signature, parameters, body = parsed_declaration(full)
        node = Parser(full, parameters, body).finish()
        rules.render(node)
        # Actual field p is unbounded in value. Other parameters are named
        # bit/count/precision/level envelopes, including the numeric exponent.
        bare = {name for name, _ in parameters if name != 'p'}
        assert rules.bare_names(node) <= bare, full
        proof = rules.Proof(node, bare)
        last, coefficient, degree = proof.derive(node)
        group = group_for(owner)
        short = re.sub(r'^(SEA|Curve)', '', owner)
        short = re.sub(r'(Work|Program)$', '', short)
        name = rules.snake(short) + '_' + rules.snake(method) + '_bound'
        original = ' '.join(name for name, _ in parameters)
        hypotheses = ''.join(f' ({proof.hypotheses[atom]} : {atom} ≤ size)' for atom in proof.atoms)
        header = f'theorem {name} {signature} (size : Nat){hypotheses} :\n    {owner}.{method} {original} ≤ {coefficient}*(size+1)^{degree} := by\n'
        # Normalize named source helpers explicitly before comparing the
        # polynomial proof. Lazy definitional equality can instead unfold
        # Nat.size recursively on a symbolic polynomial and exhaust fuel.
        helpers, pending = set(), [full]
        while pending:
            current = pending.pop()
            for child in GRAPH[current]['directProjectCalls']:
                if child in HELPER_CACHE and child not in helpers:
                    helpers.add(child)
                    pending.append(child)
        unfold = ', '.join([full, *sorted(helpers)])
        canonical = []
        for line in proof.lines:
            match = re.fullmatch(r'  have (bound\d+) : .*? := (.*)', line)
            assert match, line
            bound, term = match.groups()
            term = re.sub(r'\b(constant_bound|size_bound|bit_size|add|multiply|power|weaken|choose|subtract|divide)\b',
                r'Cryptopals.CurveArithmeticPowerModel.\1', term)
            canonical.append('  have ' + bound + ' := ' + term)
            if any(term.startswith('Cryptopals.CurveArithmeticPowerModel.' + operation + ' ')
                   for operation in ('add', 'multiply', 'power')):
                canonical.append('  norm_num only [Nat.max_def] at ' + bound)
        # Canonicalize closed coefficient/degree arithmetic before checking
        # the next application. Inferring directly into a literal Bounded
        # annotation can trigger enormous symbolic Nat.size reduction.
        text = header + '  simp only [' + unfold + ']\n' + '\n'.join(canonical) + '\n  exact ' + last + '\n'
        imports, texts = groups.setdefault(group, (set(), []))
        imports.add(owner)
        texts.append(text)
        mappings.append(dict(target=full, theorem='Cryptopals.' + group + '.' + name,
            coefficient=coefficient, degree=degree, operandBounds=proof.atoms,
            module=group, sourceDefinitionHeader=signature))
    generated = {}
    for group, (imports, texts) in groups.items():
        path = ROOT / 'lean' / (group + '.lean')
        text = '\n'.join('import ' + module for module in ['CurveArithmeticPowerModel', *sorted(imports)])
        text += '\n\nset_option autoImplicit false\nset_option Elab.async false\n\n'
        text += '/-! Complete fixed batch of source-specific control/height conversions.\nAll generated proof terms and definition expansions are kernel checked. -/\n'
        text += 'namespace Cryptopals.' + group + '\n\nopen CurveArithmeticPowerModel\n\n'
        text += '\n'.join(texts) + '\nend Cryptopals.' + group + '\n'
        if mode == 'write':
            path.write_text(text, encoding='utf8')
        else:
            assert path.read_text(encoding='utf8') == text, path
        generated[path.relative_to(ROOT).as_posix()] = rules.digest(path)
    result = dict(targetBatch='C', targets=len(targets), mappings=mappings,
        sourceSha256=generated, expandedDefinitionSourceSha256=USED_SOURCES,
        generatorSha256={Path(__file__).name: rules.digest(Path(__file__).resolve()),
            'generate_arithmetic_control_b.py': rules.digest(WORK / 'generate_arithmetic_control_b.py')},
        interpretation='Generated source manifest, not proof acceptance. Every exact theorem must compile and pass the literal-name standard-axiom audit. All constants/degrees are input-independent literals. Field p is measured by its bit length, while levels, dimensions and the full numeric exponent retain value bounds; the later original-input size profile must discharge these premises.')
    path = WORK / 'arithmetic-control-c-model-map.json'
    if mode == 'write':
        path.write_text(json.dumps(result, indent=2) + '\n', encoding='utf8')
    else:
        assert json.loads(path.read_text(encoding='utf8')) == result
    print(json.dumps(dict(written=mode == 'write', verified=mode == 'verify', targets=len(targets),
        modules={group: len(texts) for group, (_, texts) in groups.items()}, expandedSourceFiles=len(USED_SOURCES))))


if __name__ == '__main__':
    main()
