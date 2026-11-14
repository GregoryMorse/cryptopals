"""Prepare a reviewable source-only parallel-build snapshot; never upload it."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
template = (ROOT / 'lean/CompressionSuffixAdmission01.lean').read_text(encoding='utf8')
assert 'private theorem cell_64' in template and '(within : alignment < 65)' in template
modules = []
for depth in range(1, 45):
    module = 'CompressionSuffixAdmission' + str(depth).zfill(2)
    modules.append(module)
    text = template.replace('CompressionSuffixAdmission01', module).replace('checkCell 1 ', 'checkCell ' + str(depth) + ' ')
    path = ROOT / 'lean' / (module + '.lean')
    if path.exists():
        assert path.read_text(encoding='utf8') == text, module
    else:
        path.write_text(text, encoding='utf8')
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
order, dependencies = dependency_order(modules)
assert 'SubgroupHost57' not in order
assert len(order) == 66
stamp = datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')
name = 'compression-admission-' + stamp
directory = WORK / 'remote' / name
directory.mkdir(parents=True)
(directory / 'src').mkdir()
sources = {}
for module in order:
    original = ROOT / 'lean' / (module + '.lean')
    assert original.resolve().is_relative_to((ROOT / 'lean').resolve())
    target = directory / 'src' / original.name
    shutil.copyfile(original, target)
    sources[target.relative_to(directory).as_posix()] = sha256(target.read_bytes()).hexdigest()
plan = dict(modules=modules, order=order, dependencies=dependencies, sourceSha256=sources,
            toolchain='leanprover/lean4:v4.35.0-rc3', maximumCompilers=32,
            compilerMemoryMiB=2048, externalImports=['Std', 'Init.Data.Rat.Lemmas'],
            protectedExcluded=True, credentialsIncluded=False, compiledArtifactsIncluded=False)
(directory / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n', encoding='utf8')
(directory / 'lean-toolchain').write_text(plan['toolchain'] + '\n', encoding='utf8')
shutil.copyfile(WORK / 'compression_parallel_build.py', directory / 'build.py')
(directory / 'README.md').write_text('''# Compression admission source-only snapshot

This package contains 66 Lean sources: the 44 independent exact-admission
stages and their 22 prerequisite sources. It contains published teaching
fixture byte constants, not credentials, recordings or user documents.
There are no compiled artifacts or external project-package dependencies.

Use the already installed Lean 4.35.0-rc3. The builder starts at most 32
compilers, one thread each, and builds prerequisites before each dependent.
It retains source hashes, all logs, exit codes and elapsed times. On Linux
each compiler receives a 2048-MiB RLIMIT_DATA budget as well as Lean -M 2048.
No unrelated process or source directory is changed.

```text
python3 build.py --workers 32
```

This snapshot is prepared locally for explicit export approval. Preparing
it does not authorize or perform an upload. Source validity remains subject
to the resulting fresh build and the final local exact-name axiom audit.
''', encoding='utf8')
manifest = {p.relative_to(directory).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in sorted(directory.rglob('*')) if p.is_file()}
(directory / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf8')
archive = directory.with_suffix('.zip')
with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as package:
    for path in sorted(directory.rglob('*')):
        if path.is_file():
            package.write(path, arcname=path.relative_to(directory).as_posix())
summary = dict(name=name, directory=directory.relative_to(ROOT).as_posix(),
               archive=archive.relative_to(ROOT).as_posix(), archiveSha256=sha256(archive.read_bytes()).hexdigest(),
               sourceFiles=66, files=len(manifest) + 1, bytes=archive.stat().st_size,
               requestedServer='157.181.172.111', requestedDirectory='/home/morse/' + name,
               requestedMaximumCompilers=32, uploaded=False, approved=False)
(WORK / 'compression-admission-export-plan.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf8')
print(json.dumps(summary))
