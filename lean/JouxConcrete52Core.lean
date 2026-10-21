import AES

namespace Cryptopals.JouxConcrete

abbrev Byte := BitVec 8
abbrev Block := Cryptopals.AES128.State

def key1 (state : Byte) : Block :=
  Vector.ofFn (fun index => if index.val = 0 then state else 0)
def key2 (state : Byte × Byte) : Block :=
  Vector.ofFn (fun index =>
    if index.val = 0 then state.1 else if index.val = 1 then state.2 else 0)
def compress1 (state : Byte) (block : Block) : Byte :=
  (Cryptopals.AES128.encrypt (key1 state) block)[0]
def compress2 (state : Byte × Byte) (block : Block) : Byte × Byte :=
  let output := Cryptopals.AES128.encrypt (key2 state) block
  (output[0], output[1])

def leftBlocks : List Block := [
    Cryptopals.AES128.fromHex "00000000000000000000000000000001",
    Cryptopals.AES128.fromHex "01000000000000000000000000000002",
    Cryptopals.AES128.fromHex "02000000000000000000000000000004",
    Cryptopals.AES128.fromHex "03000000000000000000000000000020",
    Cryptopals.AES128.fromHex "04000000000000000000000000000018",
    Cryptopals.AES128.fromHex "0500000000000000000000000000000a",
    Cryptopals.AES128.fromHex "06000000000000000000000000000015",
    Cryptopals.AES128.fromHex "07000000000000000000000000000022",
    Cryptopals.AES128.fromHex "08000000000000000000000000000002"]
def rightBlocks : List Block := [
    Cryptopals.AES128.fromHex "00000000000000000000000000000001",
    Cryptopals.AES128.fromHex "01000000000000000000000000000002",
    Cryptopals.AES128.fromHex "02000000000000000000000000000004",
    Cryptopals.AES128.fromHex "03000000000000000000000000000020",
    Cryptopals.AES128.fromHex "04000000000000000000000000000018",
    Cryptopals.AES128.fromHex "0500000000000000000000000000000a",
    Cryptopals.AES128.fromHex "0600000000000000000000000000002b",
    Cryptopals.AES128.fromHex "07000000000000000000000000000008",
    Cryptopals.AES128.fromHex "08000000000000000000000000000011"]
def paddingBlock : Block :=
  Cryptopals.AES128.fromHex "80000000000000000000000000000480"
def digest1 (blocks : List Block) : Byte :=
  (blocks ++ [paddingBlock]).foldl compress1 0
def digest2 (blocks : List Block) : Byte × Byte :=
  (blocks ++ [paddingBlock]).foldl compress2 (0, 0)


end Cryptopals.JouxConcrete
