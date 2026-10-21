import MerkleDamgard
import Solution1_3

/-! Concrete MD4: 48 steps, little-endian words and length, and feed-forward. -/
namespace Cryptopals.MD4
open Cryptopals.MerkleDamgard Cryptopals.FixedXor
abbrev State := Vector Word 4
def initial : State := ⟨#[0x67452301,0xefcdab89,0x98badcfe,0x10325476], by rfl⟩
def wordIndex (round step : Nat) : Nat :=
  if round = 0 then step else if round = 1 then 4 * (step % 4) + step / 4
  else [0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15].getD step 0
def shift (round step : Nat) : Nat :=
  (if round = 0 then [3,7,11,19] else if round = 1 then [3,5,9,13] else [3,9,11,15]).getD
    (step % 4) 0
def roundStep (state : State) (round step : Nat) (blockWords : Vector Word 16) : State :=
  let a := state[0]; let b := state[1]; let c := state[2]; let d := state[3]
  let f := if round = 0 then (b &&& c) ||| ((~~~ b) &&& d)
    else if round = 1 then (b &&& c) ||| (b &&& d) ||| (c &&& d) else b ^^^ c ^^^ d
  let k : Word := if round = 0 then 0 else if round = 1 then 0x5a827999 else 0x6ed9eba1
  let word := blockWords.toList.getD (wordIndex round step) 0
  ⟨#[d, (a + f + word + k).rotateLeft (shift round step), b, c], by rfl⟩
def compress (state : State) (block : Block) : State :=
  let blockWords := words false block
  let final := (List.range 48).foldl
    (fun current index => roundStep current (index / 16) (index % 16) blockWords) state
  state.zipWith (· + ·) final
def digest (message : List Byte) : State := process compress initial (paddedBlocks false message)
theorem continuation (state : State) (left right : List Block) :
    process compress state (left ++ right) =
      process compress (process compress state left) right := continue_blocks _ _ _ _
theorem forgery_equation (publicState : State) (oldPadded newPadded : List Block)
    (observed : process compress initial oldPadded = publicState) :
    process compress initial (oldPadded ++ newPadded) = process compress publicState newPadded :=
  length_extension _ _ _ _ _ observed
theorem guessed_prefix_alignment (keyLength messageLength : Nat) :
    (keyLength + messageLength + (glue false (keyLength + messageLength)).length) % 64 = 0 :=
  padded_length_aligned _ _
def resume (publicState : State) (processed : Nat) (suffix : List Byte) : State :=
  process compress publicState (blocks (suffix ++ glue false (processed + suffix.length)))

theorem actual_prefix_mac_extension (key message suffix : List Byte) :
    digest (key ++ (message ++ glue false (key.length + message.length) ++ suffix)) =
      resume (digest (key ++ message))
        (key.length + message.length + (glue false (key.length + message.length)).length) suffix := by
  simpa only [digest, resume, List.length_append, List.append_assoc] using
    forged_bytes_continue compress initial false (key ++ message) suffix

def abc := Cryptopals.SingleByteXor.ascii "abc"
def abcDigest : State := ⟨#[0x7a0148a4,0x52d821af,0xe80ac15f,0x9d72a67a], by rfl⟩
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem abc_known_answer : digest abc = abcDigest := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem keyed_tamper_changes_tag :
    digest (Cryptopals.SingleByteXor.ascii "K" ++ Cryptopals.SingleByteXor.ascii "abc") ≠
    digest (Cryptopals.SingleByteXor.ascii "K" ++ Cryptopals.SingleByteXor.ascii "abd") := by
  decide +kernel
def run : IO Unit := do
  unless digest abc == abcDigest do throw (IO.userError "MD4 model vector failed")
  IO.println "MD4 abc: a448017aaf21d8525fc10ae87aa6729d"
end Cryptopals.MD4
