import Solution1_2
import Search

namespace Cryptopals.SingleByteXor
open Cryptopals.FixedXor Cryptopals.Search

def ascii (text : String) : List Byte :=
  text.toList.map fun c => BitVec.ofNat 8 c.toNat

def letterWeights : List Int :=
  [-279, -449, -410, -345, -235, -409, -419, -309, -295, -677, -464, -350, -401,
   -298, -288, -424, -725, -310, -305, -266, -388, -492, -395, -679, -420, -746]

def byteScore (byte : Byte) : Int :=
  let n := byte.toNat
  if 65 ≤ n ∧ n ≤ 90 then letterWeights.getD (n - 65) (-2000)
  else if 97 ≤ n ∧ n ≤ 122 then letterWeights.getD (n - 97) (-2000)
  else if n = 32 then -160
  else if n = 9 ∨ n = 10 ∨ n = 13 then -500
  else if n ∈ [46, 44, 59, 58, 33, 63, 39, 34, 45] then -550
  else if 48 ≤ n ∧ n ≤ 57 then -650
  else if 32 ≤ n ∧ n ≤ 126 then -1000
  else -2000

def englishScore (data : List Byte) : Int := (data.map byteScore).sum

def singleByteXor (data : List Byte) (key : Byte) : List Byte :=
  data.map fun b => b ^^^ key

theorem singleByteXor_twice (data : List Byte) (key : Byte) :
    singleByteXor (singleByteXor data key) key = data := by
  simp [singleByteXor, List.map_map, Function.comp_def, xor_twice]

theorem singleByteXor_length (data : List Byte) (key : Byte) :
    (singleByteXor data key).length = data.length := by simp [singleByteXor]

def keys : List Byte := List.ofFn (fun key : Fin 256 => BitVec.ofFin key)

theorem all_keys (key : Byte) : key ∈ keys := by
  apply List.mem_ofFn.mpr
  exact ⟨key.toFin, rfl⟩

def score (data : List Byte) (key : Byte) : Rat :=
  mkRat (englishScore (singleByteXor data key)) 1

def recover (data : List Byte) : Byte := bestBy (score data) 0 keys

theorem recover_optimal (data : List Byte) (key : Byte) :
    score data key ≤ score data (recover data) :=
  best_ge_member (score data) keys 0 key (all_keys key)

theorem recover_if_unique (data : List Byte) (key : Byte)
    (unique : ∀ candidate, candidate ≠ key → score data candidate < score data key) :
    recover data = key :=
  best_recovers_unique (score data) keys 0 key (all_keys key) unique

def inputHex := "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
def ciphertext := (decode inputHex).getD []
def expected := ascii "Cooking MC's like a pound of bacon"

theorem challenge3_decryption :
    singleByteXor ciphertext 0x58 = expected := by decide

-- video:program-entry:start
def run : IO Unit := do
  unless recover ciphertext == 0x58 do
    throw (IO.userError "Challenge 3 model example failed")
  IO.println s!"Key: 0x{encode [recover ciphertext]}"
  IO.println (String.ofList ((singleByteXor ciphertext (recover ciphertext)).map
    fun b => Char.ofNat b.toNat))

-- video:program-entry:end

end Cryptopals.SingleByteXor
