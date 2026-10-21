import SchoofOddCubicCheck
import SchoofIntegerCertificate
import Mathlib.FieldTheory.Perfect

/-! Source-shaped initial derivative and cubic checks for an odd torsion
    factor. The remaining mathematical premise is general squarefreeness of
    the odd division polynomial. -/
namespace Cryptopals.SchoofDerivativeCheck

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Polynomial

theorem squarefree_derivative_source_gcd (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int)
    (squarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1])))) :
    sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1] := by
  let parent := fromCoefficients (castCoefficients p (initial ++ [1]))
  let derivative := normalizeFieldArray p
    (integerDerivative p (initial ++ [1]))
  have derivativeMeaning :
      fromCoefficients (castCoefficients p derivative) = parent.derivative := by
    rw [normalizeFieldArray_polynomial,
      integerDerivative_correct]
  have separable : parent.Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  have coprime : IsCoprime parent
      (fromCoefficients (castCoefficients p derivative)) := by
    rw [derivativeMeaning]
    exact (Polynomial.separable_def parent).mp separable
  exact sourceMonicGcd_eq_one_of_gcd_isUnit p derivative (initial ++ [1])
    (EuclideanDomain.gcd_isUnit_iff.mpr coprime)

/-- Under squarefreeness, the exact modeled derivative-array inverse route
    passes both Python/C# Bézout guards. -/
theorem squarefree_derivative_inverse_checked (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (squarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1])))) :
    let derivative := normalizeFieldArray p
      (integerDerivative p (initial ++ [1]))
    ∃ finalC lead inverseLead,
      manualInverseInt p lead = some inverseLead ∧
      let scaled := multiplyIntegerLoops p finalC [inverseLead]
      let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
      let product := multiplyIntegerLoops p derivative result
      let check := sourceDivisionResult p initial product 1 1 (by simp)
      check.2 = [1] ∧
        sourceIntegerAdd p
          (multiplyIntegerLoops p check.1 (initial ++ [1])) check.2 = product := by
  let derivative := normalizeFieldArray p
    (integerDerivative p (initial ++ [1]))
  have canonical : normalizeFieldArray p derivative = derivative :=
    normalizeFieldArray_idempotent p _
  have unit := squarefree_derivative_source_gcd p initial squarefree
  exact SchoofInverseBridge.source_inverse_mod_checked p initial derivative
    positive parentCanonical canonical unit

end Cryptopals.SchoofDerivativeCheck
