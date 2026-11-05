import SEAElkiesFixedAddWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual ordered arguments of the fixed-root gcd: compute X^p mod F,
then negate literal X, then perform padded modular addition. Every output
domain and local budget follows from the original monic array certificate.
No computed Frobenius transcript or intermediate price is an input. -/
namespace Cryptopals.SEAElkiesFixedDifferenceWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SEAElkiesFixedInput

structure Report where
  value : List Int
  work : Nat

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) : Report :=
  let raised := SEAElkiesFixedPowerWork.compute csharp p ell input
  let negated := SEAElkiesFixedNegationWork.compute csharp p
  let added := SEAElkiesFixedAddWork.compute csharp p raised.value negated.value
  ⟨added.value,raised.work+negated.work+added.work+6⟩

def budget (p ell : Nat) : Nat :=
  SEAElkiesFixedPowerWork.budget p ell+SEAElkiesFixedNegationWork.budget p+
    SEAElkiesFixedAddWork.budget p (ell+2)+6

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).work ≤ budget p ell := by
  have raised := SEAElkiesFixedPowerWork.complete_cost csharp p ell input
  have negated := SEAElkiesFixedNegationWork.complete_cost csharp p
  have leftLength := SEAElkiesFixedPowerWork.output_length csharp p ell input
  have rightLength := SEAElkiesFixedNegationWork.output_length csharp p
  have added := SEAElkiesFixedAddWork.complete_cost csharp p (ell+2)
    (SEAElkiesFixedPowerWork.compute csharp p ell input).value (SEAElkiesFixedNegationWork.compute csharp p).value
    (SEAElkiesFixedPowerWork.output_canonical csharp p ell input) (SEAElkiesFixedNegationWork.output_canonical csharp p)
    (by omega) (by omega)
  unfold compute budget
  dsimp only
  omega

theorem output_normalized (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    normalizeFieldArray p (compute csharp p ell input).value=(compute csharp p ell input).value :=
  SEAElkiesFixedAddWork.output_normalized csharp p _ _

theorem output_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    Canonical p (compute csharp p ell input).value := SEAElkiesFixedAddWork.output_canonical csharp p _ _

theorem output_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).value.length ≤ ell+2 := by
  have added := SEAElkiesFixedAddWork.output_length csharp p
    (SEAElkiesFixedPowerWork.compute csharp p ell input).value (SEAElkiesFixedNegationWork.compute csharp p).value
  have leftLength := SEAElkiesFixedPowerWork.output_length csharp p ell input
  have rightLength := SEAElkiesFixedNegationWork.output_length csharp p
  exact added.trans (max_le (by omega) (by omega))

theorem sharp_output_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) (level : 1 ≤ ell) :
    (compute csharp p ell input).value.length ≤ ell+1 := by
  have added := SEAElkiesFixedAddWork.output_length csharp p
    (SEAElkiesFixedPowerWork.compute csharp p ell input).value (SEAElkiesFixedNegationWork.compute csharp p).value
  have leftLength := SEAElkiesFixedPowerWork.output_length csharp p ell input
  have rightLength := SEAElkiesFixedNegationWork.output_length csharp p
  exact added.trans (max_le leftLength (by omega))

theorem output_bits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    SEASeriesReductionWork.Bounded (compute csharp p ell input).value p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size (output_canonical csharp p ell input value member) (Nat.le_refl _)

theorem polynomial_value (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    denote p (compute csharp p ell input).value=X^p%polynomial p ell input-X := by
  change denote p (SEAElkiesFixedAddWork.compute csharp p
    (SEAElkiesFixedPowerWork.compute csharp p ell input).value (SEAElkiesFixedNegationWork.compute csharp p).value).value=_
  rw [SEAElkiesFixedAddWork.polynomial_value,SEAElkiesFixedPowerWork.polynomial_value,
    SEAElkiesFixedNegationWork.polynomial_value,sub_eq_add_neg]

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute false p ell input).value=(compute true p ell input).value := by
  change (SEAElkiesFixedAddWork.compute false p
    (SEAElkiesFixedPowerWork.compute false p ell input).value (SEAElkiesFixedNegationWork.compute false p).value).value=_
  rw [SEAElkiesFixedPowerWork.host_agreement,SEAElkiesFixedNegationWork.host_agreement]
  exact SEAElkiesFixedAddWork.host_agreement p _ _

end Cryptopals.SEAElkiesFixedDifferenceWork
