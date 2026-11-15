"""Derive the weaker-path proof family, reusing existing public word algebra.

Generated declarations are candidates until Lean checks them. Original
sources and the established 126-condition implementation stay unchanged.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'outputs/research/mathematics'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import without_comments
from build_lean_serial import dependency_order

repair = json.loads((BASE / 'md4-paper124-repair-plan.json').read_text(encoding='utf8'))
old_modules = repair['moduleOrder']
new_module = {old: old.replace('MD4Wang', 'MD4Paper124', 1) for old in old_modules}
dependent = {row['name'] for row in repair['pathDependentDeclarations']}
public = {row['name'].rsplit('.', 1)[1]: row['name'].replace(
    row['module'], new_module[row['module']], 1)
    for row in repair['pathDependentDeclarations'] if not row['private']}
name_pattern = re.compile(r"(?<![\w.'])\b(" + '|'.join(map(re.escape, sorted(public, key=len, reverse=True))) + r")\b")
decl = re.compile(r"^(?:(private|protected)\s+)?(theorem|lemma|def|abbrev)\s+([\w']+)\b", re.M)
generated, pins = [], {}


def rewrite(text):
    for old_name in sorted(dependent, key=len, reverse=True):
        module = old_name.split('.')[1]
        new_name = old_name.replace(module, new_module[module], 1)
        text = text.replace(old_name, new_name)
        text = text.replace(old_name.removeprefix('Cryptopals.'), new_name.removeprefix('Cryptopals.'))
    text = name_pattern.sub(lambda match: public[match.group(1)], text)
    text = text.replace('Cryptopals.MD4Path55.allConditions', 'Cryptopals.MD4Paper124Path55.conditions')
    return text


for old in old_modules:
    path = ROOT / 'lean' / (old + '.lean')
    original = path.read_text(encoding='utf8')
    pins['lean/' + old + '.lean'] = sha256(path.read_bytes()).hexdigest()
    text = re.sub(r'^set_option [^\n]*\n', '', original, flags=re.M)
    start = text.index('namespace Cryptopals.' + old) + len('namespace Cryptopals.' + old)
    end = text.rindex('end Cryptopals.' + old)
    body = text[start:end]
    code = without_comments(body)
    matches = list(decl.finditer(code))
    assert matches and not re.search(r'^@\[', code, re.M), old
    chunks = {match.group(3): body[match.start():matches[index + 1].start()
        if index + 1 < len(matches) else len(body)] for index, match in enumerate(matches)}
    private_names = {match.group(3) for match in matches if match.group(1) == 'private'}
    copied_public_support = set()
    for match in matches:
        name = match.group(3)
        if match.group(1) == 'private' or match.group(2) not in ('theorem', 'lemma'):
            continue
        if 'Cryptopals.' + old + '.' + name in dependent:
            continue
        statement = chunks[name].split(':=', 1)[0]
        if any(re.search(r'\b' + re.escape(private) + r'\b', without_comments(statement))
                for private in private_names):
            copied_public_support.add(name)
    original_public = {match.group(3): 'Cryptopals.' + old + '.' + match.group(3)
        for match in matches if match.group(1) != 'private' and match.group(2) != 'abbrev'
        and 'Cryptopals.' + old + '.' + match.group(3) not in dependent
        and match.group(3) not in copied_public_support}
    original_pattern = re.compile(r"(?<![\w.'])\b(" + '|'.join(map(re.escape,
        sorted(original_public, key=len, reverse=True))) + r")\b") if original_public else None
    required = '\n'.join(chunks[match.group(3)] for match in matches
        if 'Cryptopals.' + old + '.' + match.group(3) in dependent or match.group(3) in copied_public_support)
    reachable = set()
    while True:
        more = {name for name in private_names - reachable
            if re.search(r'\b' + re.escape(name) + r'\b', without_comments(required))}
        if not more:
            break
        reachable.update(more)
        required += '\n' + '\n'.join(chunks[name] for name in more)
    # Imported public word algebra remains accessible through the original
    # namespace; no duplicate declarations or private aliases are necessary.
    opens = list(dict.fromkeys(re.findall(r'^open [^\n]+', code, re.M)))
    fragments = []
    for index, match in enumerate(matches):
        stop = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        chunk = body[match.start():stop]
        qualified = 'Cryptopals.' + old + '.' + match.group(3)
        visibility, kind, name = match.groups()
        if visibility != 'private' and qualified not in dependent and name not in copied_public_support:
            if kind == 'abbrev':
                fragments.append('abbrev ' + name + ' := @' + qualified + '\n\n')
            continue
        if visibility == 'private' and name not in reachable:
            continue
        # Keep the declaration's own basename; qualify all dependent uses.
        prefix = chunk[:match.end() - match.start()]
        remainder = rewrite(chunk[len(prefix):])
        if name in copied_public_support:
            prefix = 'private ' + prefix
        for support in copied_public_support:
            remainder = remainder.replace('Cryptopals.' + old + '.' + support, support)
            remainder = remainder.replace(old + '.' + support, support)
        if original_pattern:
            remainder = original_pattern.sub(lambda match: original_public[match.group(1)], remainder)
        if qualified in dependent and '(condition :' in remainder:
            header = remainder[:remainder.index(':=')]
            header, changed = re.subn(r'(\(member\s*:\s*condition\s*\u2208\s*)[^)]+(\))',
                r'\g<1>Cryptopals.MD4Paper124Path55.conditions\2', header)
            assert changed == 1, qualified
            chunk = prefix + header + ':=\n  (List.all_eq_true.mp path) condition member\n\n'
        else:
            # All these literal membership witnesses are finite paper-table checks.
            def membership(match):
                parts = match.group(1)
                return '(by decide)' if any(word in parts for word in
                    ['MD4Paper124Path55.conditions', 'firstConditions', 'laterConditions']) else match.group(0)
            remainder = re.sub(r'\(by\s+simp(?:\s+only)?\s*\[([^\]]*)\]\s*\)', membership, remainder)
            chunk = prefix + remainder
        fragments.append(re.sub(r'^open [^\n]+\n', '', chunk, flags=re.M))
    new = new_module[old]
    # Only earlier weaker-path modules can occur as dependencies.
    referenced = [new_module[module] for module in old_modules
                  if module != old and any(('Cryptopals.' + new_module[module] + '.') in text
                    for text in fragments)]
    header = ('import ' + old + '\nimport MD4Paper124Path55\n' +
        ''.join('import ' + module + '\n' for module in referenced) +
        '\nset_option autoImplicit false\nset_option Elab.async false\n' +
        'set_option maxHeartbeats 5000000\nset_option maxRecDepth 4096\n\n' +
        '/-! Weaker corrected-paper path. Public word algebra is reused from\n' + old +
        '; only path-dependent results and private support are rechecked.\n' +
        'Generated candidates require source/name acceptance. -/\n' +
        'namespace Cryptopals.' + new + '\n\n' + '\n'.join(opens) +
        '\nopen Cryptopals.' + old + '\n\n')
    final = ''
    if old == 'MD4WangCollision55':
        final = '''
theorem corrected_paper_collision (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Collision.message block.toList \u2260
      Cryptopals.MD4Collision.message (Cryptopals.MD4Collision.applyWangDifferential block.toList) \u2227
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message block.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential block.toList)) :=
  \u27e8Cryptopals.MD4WangCollision55.wang_messages_distinct block,
    full_path_implies_digest_collision block path\u27e9
'''
    output = header + ''.join(fragments) + final + '\nend Cryptopals.' + new + '\n'
    target = ROOT / 'lean' / (new + '.lean')
    target.write_text(output, encoding='utf8')
    generated.append(new)

roots = ['MD4Paper124Path55', *generated]
order, graph = dependency_order(roots)
assert 'SubgroupHost57' not in order
plan = dict(planOnly=True, modules=roots, order=order, dependencies=graph,
    originalSourceSha256=pins, newSources={
        'lean/' + module + '.lean': sha256((ROOT / 'lean' / (module + '.lean')).read_bytes()).hexdigest()
        for module in roots}, generatedFrom='outputs/research/mathematics/md4-paper124-repair-plan.json',
    completeR104b4=False, completeGoal=False)
(BASE / 'md4-paper124-source-plan.json').write_text(json.dumps(plan, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(candidateModules=len(roots), dependencyModules=len(order), proofAccepted=False)))
