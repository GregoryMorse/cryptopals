import MD4FirstRoundWork55
import MD4SecondRound55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4SecondPrefixWork55

abbrev Block := Vector (BitVec 32) 16

def run (block : Block) (count : Nat) : MD4StepWork55.Report MD4.State :=
  let first := MD4FirstRoundWork55.firstPrefix MD4.initial block 16
  let second := MD4StepWork55.walk (fun index state => MD4.roundStep state 1 index block) first.value count
  ⟨second.value, first.forward + second.forward, first.inverse + second.inverse⟩

attribute [local irreducible] run MD4FirstRoundWork55.firstPrefix

theorem result (block : Block) (count : Nat) :
    (run block count).value = MD4SecondRound55.secondPrefix block count := by
  induction count with
  | zero =>
      simp only [run, MD4StepWork55.walk, MD4SecondRound55.secondPrefix]
      exact MD4FirstRoundWork55.prefix_result _ _ _
  | succ count ih =>
      simp only [run, MD4StepWork55.walk] at ih ⊢
      rw [ih]
      rfl

theorem forward (block : Block) (count : Nat) : (run block count).forward = 16 + count := by
  simp only [run, MD4FirstRoundWork55.prefix_forward, MD4StepWork55.walk_forward]

theorem inverse (block : Block) (count : Nat) : (run block count).inverse = 0 := by
  simp only [run, MD4FirstRoundWork55.prefix_inverse, MD4StepWork55.walk_inverse, Nat.zero_add]

end Cryptopals.MD4SecondPrefixWork55
