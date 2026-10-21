import SEAElkiesKernelBaseChange
import SchoofPairProjective

set_option autoImplicit false

/-! A base-field zero-or-Bézout certificate controls the same projective
branch at either sign of a curve point in every extension field. -/
namespace Cryptopals.SEAElkiesBranchBaseChange

open Polynomial
open SchoofTorsionRing (Pair zero)
open SchoofPairProjective (CheckedValue)
open SEAElkiesKernelBaseChange

variable {F E : Type*} [Field F] [Field E] [DecidableEq F]

omit [DecidableEq F] in
theorem checked_value_evaluate_zero_iff
    (hom : F →+* E) (psi f : F[X]) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (value : Pair F[X]) (checked : CheckedValue psi f value) :
    evaluateAtHom hom x y value = 0 ↔ value = zero := by
  constructor
  · intro evaluatedZero
    rcases checked with sourceZero | ⟨inverse, quotient, certificate⟩
    · exact sourceZero
    · have evaluatedCertificate :=
        congrArg (fun polynomial : F[X] => polynomial.eval₂ hom x)
          certificate
      simp only [Polynomial.eval₂_mul, Polynomial.eval₂_add,
        Polynomial.eval₂_one, root, zero_mul, zero_add] at evaluatedCertificate
      have normNonzero :
          (value.constant ^ 2 - value.timesY ^ 2 * f).eval₂ hom x ≠ 0 := by
        intro normZero
        rw [normZero] at evaluatedCertificate
        simp at evaluatedCertificate
      have curveSquare : y ^ 2 = f.eval₂ hom x := by
        simpa [pow_two] using curveEquation
      have normIdentity := SchoofComponentSplit.norm_evaluation
        (value.constant.eval₂ hom x) (value.timesY.eval₂ hom x)
        y (f.eval₂ hom x) curveSquare
      apply (normNonzero ?_).elim
      rw [Polynomial.eval₂_sub, Polynomial.eval₂_mul,
        Polynomial.eval₂_pow, Polynomial.eval₂_pow]
      rw [← normIdentity]
      change value.constant.eval₂ hom x +
        value.timesY.eval₂ hom x * y = 0 at evaluatedZero
      rw [evaluatedZero, zero_mul]
  · intro sourceZero
    rw [sourceZero]
    simp [evaluateAtHom, zero]

omit [DecidableEq F] in
theorem checked_value_both_signs
    (hom : F →+* E) (psi f : F[X]) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (value : Pair F[X]) (checked : CheckedValue psi f value) :
    (evaluateAtHom hom x y value = 0 ↔ value = zero) ∧
      (evaluateAtHom hom x (-y) value = 0 ↔ value = zero) := by
  constructor
  · exact checked_value_evaluate_zero_iff hom psi f x y
      root curveEquation value checked
  · apply checked_value_evaluate_zero_iff hom psi f x (-y)
      root (by simpa using curveEquation) value checked

end Cryptopals.SEAElkiesBranchBaseChange
