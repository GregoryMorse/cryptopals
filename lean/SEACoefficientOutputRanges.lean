import SEACoefficientRowsWork

set_option autoImplicit false
set_option Elab.async false

/-! Output ranges are independent of the larger scalar cost certificates.
These small interfaces supply the canonical-cell invariants of the direct,
logarithm and exponential loops. -/
namespace Cryptopals.SEACoefficientOutputRanges

open SEACoefficientRowsWork

attribute [local irreducible] SEACoefficientRowPrograms.compute direct exponential

theorem seed_canonical (csharp : Bool) (p denominator : Nat) (positive : 0<p) (parameter : Int)
    (answer : SEAHeightProgram.Environment) (returned : (seed csharp p denominator parameter).value=some answer) :
    0 ≤ answer 10 ∧ answer 10<p :=
  SEACoefficientRowPrograms.returned_canonical csharp p positive (.seed denominator) (seedFrame parameter)
    answer returned 10 (by simp [SEACoefficientRowPrograms.outputs])

theorem direct_canonical (csharp : Bool) (p k : Nat) (positive : 0<p) (cells : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (direct csharp p k cells).value=some answer) :
    0 ≤ answer 16 ∧ answer 16<p :=
  SEACoefficientRowPrograms.returned_canonical csharp p positive .direct (directFrame k cells)
    answer ((direct_value csharp p k cells).symm.trans returned) 16 (by simp [SEACoefficientRowPrograms.outputs])

theorem log_canonical (csharp : Bool) (p ell k : Nat) (positive : 0<p) (source target : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (logarithm csharp p ell k source target).value=some answer) :
    0 ≤ answer 16 ∧ answer 16<p :=
  SEACoefficientRowPrograms.returned_canonical csharp p positive .logarithm (logFrame ell k source target)
    answer returned 16 (by simp [SEACoefficientRowPrograms.outputs])

theorem exp_canonical (csharp : Bool) (p n : Nat) (positive : 0<p) (logarithm coefficients : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (exponential csharp p n logarithm coefficients).value=some answer) :
    0 ≤ answer 8 ∧ answer 8<p :=
  SEACoefficientRowPrograms.returned_canonical csharp p positive .exponential (expFrame n logarithm coefficients)
    answer ((exp_value csharp p n logarithm coefficients).symm.trans returned) 8 (by simp [SEACoefficientRowPrograms.outputs])

theorem seed_bits (csharp : Bool) (p denominator : Nat) (positive : 0<p) (parameter : Int)
    (answer : SEAHeightProgram.Environment) (returned : (seed csharp p denominator parameter).value=some answer) :
    (answer 10).natAbs.size ≤ p.size :=
  SchoofCrtStepWork.canonical_bits _ p p.size (seed_canonical csharp p denominator positive parameter answer returned) (Nat.le_refl _)

theorem direct_bits (csharp : Bool) (p k : Nat) (positive : 0<p) (cells : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (direct csharp p k cells).value=some answer) :
    (answer 16).natAbs.size ≤ p.size :=
  SchoofCrtStepWork.canonical_bits _ p p.size (direct_canonical csharp p k positive cells answer returned) (Nat.le_refl _)

theorem log_bits (csharp : Bool) (p ell k : Nat) (positive : 0<p) (source target : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (logarithm csharp p ell k source target).value=some answer) :
    (answer 16).natAbs.size ≤ p.size :=
  SchoofCrtStepWork.canonical_bits _ p p.size (log_canonical csharp p ell k positive source target answer returned) (Nat.le_refl _)

theorem exp_bits (csharp : Bool) (p n : Nat) (positive : 0<p) (logarithm coefficients : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (exponential csharp p n logarithm coefficients).value=some answer) :
    (answer 8).natAbs.size ≤ p.size :=
  SchoofCrtStepWork.canonical_bits _ p p.size (exp_canonical csharp p n positive logarithm coefficients answer returned) (Nat.le_refl _)

end Cryptopals.SEACoefficientOutputRanges
