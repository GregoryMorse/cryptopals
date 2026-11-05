import SEAElkiesFixedGcdWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete fixed-root filter from the original specialized monic array.
Power, separate negation/addition, full Euclid and terminal monic scaling
are executed in source order. No root, splitting type or successful gcd
trace is supplied. Every budget is a function of p and ell alone. -/
namespace Cryptopals.SEAElkiesFixedRootWork

open SchoofIntBridge SchoofCanonicalCoefficients SEAElkiesFixedInput

structure Report where
  value : List Int
  work : Nat

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) : Report :=
  let difference := SEAElkiesFixedDifferenceWork.compute csharp p ell input
  let fixed := SEAElkiesFixedGcdWork.compute csharp p input.coefficients difference.value
    (normalized p ell input) (SEAElkiesFixedDifferenceWork.output_normalized csharp p ell input)
  ⟨fixed.value,difference.work+fixed.work+4⟩

def budget (p ell : Nat) : Nat := SEAElkiesFixedDifferenceWork.budget p ell+SEAElkiesFixedGcdWork.budget p (ell+2)+4

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).work ≤ budget p ell := by
  have difference := SEAElkiesFixedDifferenceWork.complete_cost csharp p ell input
  have fixed := SEAElkiesFixedGcdWork.complete_cost csharp p (ell+2) (by omega) input.coefficients
    (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value (normalized p ell input)
    (SEAElkiesFixedDifferenceWork.output_normalized csharp p ell input)
    (by rw [input.length_eq]) (SEAElkiesFixedDifferenceWork.output_length csharp p ell input)
  unfold compute budget
  dsimp only
  omega

theorem value_exact (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).value=sourceMonicGcd p input.coefficients
      (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value :=
  SEAElkiesFixedGcdWork.value_exact csharp p input.coefficients
    (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value (normalized p ell input)
    (SEAElkiesFixedDifferenceWork.output_normalized csharp p ell input)

theorem output_normalized (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    normalizeFieldArray p (compute csharp p ell input).value=(compute csharp p ell input).value :=
  SEAElkiesFixedGcdWork.output_normalized csharp p input.coefficients
    (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value (normalized p ell input)
    (SEAElkiesFixedDifferenceWork.output_normalized csharp p ell input)

theorem output_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    Canonical p (compute csharp p ell input).value := SEAElkiesFixedGcdWork.output_canonical csharp p input.coefficients
      (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value (normalized p ell input)
      (SEAElkiesFixedDifferenceWork.output_normalized csharp p ell input)

theorem output_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).value.length ≤ ell+2 :=
  SEAElkiesFixedGcdWork.output_length csharp p (ell+2) input.coefficients
    (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value (normalized p ell input)
    (SEAElkiesFixedDifferenceWork.output_normalized csharp p ell input) (by rw [input.length_eq])
    (SEAElkiesFixedDifferenceWork.output_length csharp p ell input)

theorem output_bits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    SEASeriesReductionWork.Bounded (compute csharp p ell input).value p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size (output_canonical csharp p ell input value member) (Nat.le_refl _)

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute false p ell input).value=(compute true p ell input).value := by
  rw [value_exact,value_exact,SEAElkiesFixedDifferenceWork.host_agreement]

end Cryptopals.SEAElkiesFixedRootWork
