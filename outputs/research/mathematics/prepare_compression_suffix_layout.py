"""Emit exact shared bytes and small header probes for the suffix proof."""
from pathlib import Path
from hashlib import sha256
import json

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
data = json.loads((WORK / 'compression-static-lengths.json').read_text(encoding='utf8'))
values = {
    'headerPrefix': b'POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=',
    'secret': data['secret'].encode('ascii'),
    'alphabet': data['alphabet'].encode('ascii'),
    'beforeLength': b'\r\nContent-Length: ',
    'separator': b'\r\n\r\n',
    'marker': b'sessionid=',
}
source = ('import LZSSProgram\n\nset_option autoImplicit false\nset_option Elab.async false\n'
          'set_option maxRecDepth 8192\n\nnamespace Cryptopals.CompressionSuffixLayout\n\n'
          'open LZSS\n\n')
for name, value in values.items():
    source += 'def ' + name + ' : List Byte := ' + json.dumps(list(value), separators=(',', ':')) + '\n\n'
source += 'def alignments : List (List Byte) := [\n'
source += ',\n'.join(json.dumps(list(bytes.fromhex(value)), separators=(',', ':')) for value in data['alignmentsHex'])
source += ']\n\n'
source += '''def decimal (length : Nat) : List Byte :=
  if length < 100 then [BitVec.ofNat 8 (48 + length / 10), BitVec.ofNat 8 (48 + length % 10)]
  else [BitVec.ofNat 8 (48 + length / 100), BitVec.ofNat 8 (48 + length / 10 % 10),
    BitVec.ofNat 8 (48 + length % 10)]

def headerFor (payloadLength : Nat) : List Byte :=
  headerPrefix ++ secret ++ beforeLength ++ decimal payloadLength ++ separator

def inputFor (depth alignment : Nat) (candidate : Byte) : List Byte :=
  let prefixBytes := alignments[alignment]?.getD []
  let payloadLength := prefixBytes.length + marker.length + depth
  headerFor payloadLength ++ prefixBytes ++ marker ++ secret.take (depth - 1) ++ [candidate]

def boundaryFor (depth alignment : Nat) : Nat :=
  let prefixBytes := alignments[alignment]?.getD []
  (headerFor (prefixBytes.length + marker.length + depth)).length + prefixBytes.length

theorem exact_layout : headerPrefix.length = 54 ∧ secret.length = 44 ∧ alphabet.length = 65 ∧
    beforeLength.length = 18 ∧ marker.length = 10 ∧ separator.length = 4 ∧
    alignments.length = 65 ∧ alphabet.Nodup ∧
    (alignments.zipIdx.all (fun entry => entry.1.length == entry.2)) = true := by decide +kernel

end Cryptopals.CompressionSuffixLayout
'''
(ROOT / 'lean/CompressionSuffixLayout.lean').write_text(source, encoding='utf8')
probe = '''import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderProbe

theorem exact_header_15 :
    (LZSS.compress (CompressionSuffixLayout.headerFor 15)).length = 228 := by decide +kernel

end Cryptopals.CompressionHeaderProbe
'''
(ROOT / 'lean/CompressionHeaderProbe.lean').write_text(probe, encoding='utf8')
print(json.dumps(dict(prepared=True, fixtureSha256=sha256((WORK / 'compression-static-lengths.json').read_bytes()).hexdigest(),
                     exactCompressorProbe=True, sourceOffset=44)))
