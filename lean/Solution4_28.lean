import MerkleDamgard
import Solution1_3

/-! Concrete SHA-1 schedule, all 80 rounds, feed-forward and byte padding. -/
namespace Cryptopals.SHA1
open Cryptopals.MerkleDamgard Cryptopals.FixedXor
abbrev State := Vector Word 5
def initial : State := ⟨#[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0], by rfl⟩
def expand (values : List Word) : List Word :=
  let n := values.length
  values ++ [((values.getD (n-3) 0) ^^^ (values.getD (n-8) 0) ^^^
    (values.getD (n-14) 0) ^^^ (values.getD (n-16) 0)).rotateLeft 1]
def schedule (block : Block) : List Word :=
  (List.range 64).foldl (fun values _ => expand values) (words true block).toList
def round (state : State) (index : Nat) (word : Word) : State :=
  let a := state[0]; let b := state[1]; let c := state[2]; let d := state[3]; let e := state[4]
  let f := if index < 20 then (b &&& c) ||| ((~~~ b) &&& d)
    else if index < 40 then b ^^^ c ^^^ d
    else if index < 60 then (b &&& c) ||| (b &&& d) ||| (c &&& d) else b ^^^ c ^^^ d
  let k : Word := if index < 20 then 0x5a827999 else if index < 40 then 0x6ed9eba1
    else if index < 60 then 0x8f1bbcdc else 0xca62c1d6
  ⟨#[a.rotateLeft 5 + f + e + word + k, a, b.rotateLeft 30, c, d], by rfl⟩
def compress (state : State) (block : Block) : State :=
  let final := ((List.range 80).zip (schedule block)).foldl
    (fun current entry => round current entry.1 entry.2) state
  state.zipWith (· + ·) final
def digest (message : List Byte) : State := process compress initial (paddedBlocks true message)
def prefixMac (key message : List Byte) : State := digest (key ++ message)
theorem expansion_length (values : List Word) : (expand values).length = values.length + 1 := by
  simp [expand]
theorem continuation (state : State) (left right : List Block) :
    process compress state (left ++ right) =
      process compress (process compress state left) right := continue_blocks _ _ _ _
theorem prefix_mac_definition (key message : List Byte) :
    prefixMac key message = digest (key ++ message) := rfl
def abc := Cryptopals.SingleByteXor.ascii "abc"
def abcDigest : State := ⟨#[0xa9993e36,0x4706816a,0xba3e2571,0x7850c26c,0x9cd0d89d], by rfl⟩
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem abc_known_answer : digest abc = abcDigest := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem keyed_tamper_changes_tag :
    prefixMac (Cryptopals.SingleByteXor.ascii "K")
      (Cryptopals.SingleByteXor.ascii "abc") ≠
    prefixMac (Cryptopals.SingleByteXor.ascii "K")
      (Cryptopals.SingleByteXor.ascii "abd") := by decide +kernel
def run : IO Unit := do
  unless digest abc == abcDigest do throw (IO.userError "SHA-1 model vector failed")
  IO.println "SHA-1 abc: a9993e364706816aba3e25717850c26c9cd0d89d"
end Cryptopals.SHA1
