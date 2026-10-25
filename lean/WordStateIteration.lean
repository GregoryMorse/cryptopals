import WordMontgomeryReduction

set_option autoImplicit false

/-! State refinement for a finite word loop, without expanding its state
representation repeatedly in the induction proof. -/
namespace Cryptopals.WordStateIteration

def iterate {State : Type} (next : State → State) : Nat → State → State
  | 0, value => value
  | count + 1, value => iterate next count (next value)

theorem montgomery_contract {State : Type} (next : State → State) (pack : State → Nat)
    (bounded : State → Prop) (radix prime : Nat)
    (law : ∀ value, bounded value → bounded (next value) ∧
      pack (next value) = WordMontgomeryReduction.step radix prime (pack value))
    (count : Nat) (value : State) (within : bounded value) :
    bounded (iterate next count value) ∧
      pack (iterate next count value) = WordMontgomeryReduction.run radix prime count (pack value) := by
  induction count generalizing value with
  | zero => exact ⟨within, rfl⟩
  | succ count ih =>
      have current := law value within
      have later := ih (next value) current.1
      exact ⟨later.1, later.2.trans (congrArg (WordMontgomeryReduction.run radix prime count) current.2)⟩

end Cryptopals.WordStateIteration
