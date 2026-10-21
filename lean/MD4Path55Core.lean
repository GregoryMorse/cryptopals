import MD4Generated55

set_option autoImplicit false

namespace Cryptopals.MD4Path55

open Cryptopals.MD4Collision

abbrev Word := BitVec 32

def generatedBlock : Vector Word 16 :=
  Vector.ofFn (fun index => Cryptopals.MD4Generated55.generatedLeft.getD index.val 0)

theorem generated_block_matches_words :
    generatedBlock.toList = Cryptopals.MD4Generated55.generatedLeft := by decide

/-- Step indices 0..15 are round one, 16..31 round two and 32..47 round three.
    Index 48 denotes the initial b0 word. -/
def stepWord (block : Vector Word 16) (index : Nat) : Word :=
  if index = 48 then Cryptopals.MD4.initial[1]
  else
    ((List.range (index + 1)).foldl
      (fun state step => Cryptopals.MD4.roundStep state (step / 16) (step % 16) block)
      Cryptopals.MD4.initial)[1]

structure BitCondition where
  lhsStep : Nat
  lhsBit : Nat
  equal : Bool
  rhsStep : Nat
  rhsBit : Nat

def holds (block : Vector Word 16) (condition : BitCondition) : Bool :=
  let left := (stepWord block condition.lhsStep).getLsbD condition.lhsBit
  let right := if condition.rhsStep = 49 then false
    else (stepWord block condition.rhsStep).getLsbD condition.rhsBit
  if condition.equal then left == right else left != right

end Cryptopals.MD4Path55
