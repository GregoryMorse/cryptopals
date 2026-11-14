"""Generate/check static handwritten-compression lengths, with no protocol runner.

This is finite computation evidence, not a kernel proof equating the resulting
table to the Lean codec. Neither encryption nor a recovery service is loaded.
"""
from datetime import UTC, datetime
from functools import lru_cache
from hashlib import sha256
import ast
import json
from pathlib import Path
import runpy
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
WORK = ROOT / 'outputs/research/mathematics'
TARGET = WORK / 'compression-static-lengths.json'
source_path = ROOT / 'Python/Set7/Solution7_51.py'
constants = {}
for node in ast.parse(source_path.read_text(encoding='utf8')).body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        if node.targets[0].id in ('COOKIE', 'ALPHABET'):
            constants[node.targets[0].id] = ast.literal_eval(node.value)
secret, alphabet = constants['COOKIE'], constants['ALPHABET']
codec = runpy.run_path(str(ROOT / 'Python/Set7/lzss_manual.py'))
manual_sha = runpy.run_path(str(ROOT / 'Python/Set5/sha256_manual.py'))['digest']
alignments = []
for index in range(65):
    blocks = []
    for block in range(4):
        value = b'CBC alignment' + bytes((index >> 8, index & 255, block >> 8, block & 255))
        checked = manual_sha(value)
        assert checked == sha256(value).digest()
        blocks.append(checked)
    alignments.append(b''.join(blocks)[:index])


def request(payload):
    return (b'POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=' + secret +
            b'\r\nContent-Length: ' + str(len(payload)).encode('ascii') + b'\r\n\r\n' + payload)


@lru_cache(maxsize=None)
def raw_profile(candidate):
    return [len(codec['compress'](request(prefix + b'sessionid=' + candidate))) for prefix in alignments]


def manual_score(profile):
    total, maximum, ordered = 0, 0, []
    for value in profile:
        total += value
        maximum = max(maximum, value)
        position = len(ordered)
        while position and ordered[position - 1] > value:
            position -= 1
        ordered.insert(position, value)
    result = (total, maximum, *ordered)
    assert result == (sum(profile), max(profile), *sorted(profile))
    return result


def generate():
    start = time.monotonic()
    channels = {}
    for cbc in (False, True):
        name = 'cbc' if cbc else 'stream'
        beam, stages = [b''], []
        for index in range(len(secret)):
            records = []
            for prior in beam:
                for letter in alphabet:
                    candidate = prior + bytes([letter])
                    raw = raw_profile(candidate)
                    profile = [((value // 16) + 1) * 16 for value in raw] if cbc else raw
                    records.append((candidate, manual_score(profile), raw))
            best = min(row[1] for row in records)
            minima = [row[0] for row in records if row[1] == best]
            target = secret[:index + 1]
            position = next((i for i, row in enumerate(records) if row[0] == target), None)
            rank = (sum(row[1] == best for row in records[:position]) if position is not None else None)
            survives = position is not None and records[position][1] == best and rank < 8
            after = minima[:8]
            stages.append(dict(depth=index + 1, beam=[value.decode('ascii') for value in beam],
                               candidates=[dict(word=value.decode('ascii'), rawLengths=raw) for value, _, raw in records],
                               targetPosition=position, earlierMinimumRank=rank, minimumCount=len(minima),
                               bestScore=list(best), winners=[value.decode('ascii') for value in after], survives=survives))
            print(json.dumps(dict(channel=name, depth=index + 1, inputBeam=len(beam),
                                  minimumCount=len(minima), targetRank=rank, survives=survives)), flush=True)
            beam = after
            if not survives:
                break
        channels[name] = dict(stages=stages, final=[value.decode('ascii') for value in beam],
                              passed=beam == [secret] and len(stages) == len(secret),
                              queries=65 * sum(len(stage['candidates']) for stage in stages))
    sources = ['Python/Set7/lzss_manual.py', 'Python/Set7/Solution7_51.py',
               'Python/Set5/sha256_manual.py', 'Python/Set5/arithmetic.py',
               'outputs/research/mathematics/compression_length_fixture.py']
    return dict(recordedAtUtc=datetime.now(UTC).isoformat(), pureStaticCompression=True,
                protocolRunnersImported=False, encryptionExecuted=False, kernelCertificate=False,
                secret=secret.decode('ascii'), alphabet=alphabet.decode('ascii'),
                alignmentsHex=[value.hex() for value in alignments], channels=channels,
                passed=all(value['passed'] for value in channels.values()),
                uniqueProfiles=raw_profile.cache_info().currsize,
                seconds=round(time.monotonic() - start, 3),
                sourceSha256={path: sha256((ROOT / path).read_bytes()).hexdigest() for path in sources})


if __name__ == '__main__':
    assert len(sys.argv) == 2 and sys.argv[1] in ('generate', 'verify')
    result = generate()
    if sys.argv[1] == 'generate':
        TARGET.write_text(json.dumps(result, separators=(',', ':')) + '\n', encoding='utf8')
    else:
        previous = json.loads(TARGET.read_text(encoding='utf8'))
        for key in ('recordedAtUtc', 'seconds'):
            result[key] = previous[key]
        assert previous == result
    print(json.dumps(dict(passed=result['passed'], seconds=result['seconds'],
                         uniqueProfiles=result['uniqueProfiles'], kernelCertificate=False)), flush=True)
    sys.exit(0 if result['passed'] else 1)
