import SchoofOddDegree

/-! The represented odd division-polynomial array and its unit-scaled
    monic host modulus specialize to the classical polynomial over every
    extension field. -/
namespace Cryptopals.SchoofOddRootBridge

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

variable {E : Type*} [Field E]

/-- Evaluate the general represented odd source array in any extension
    field: it is precisely the classical odd division polynomial there. -/
theorem source_odd_eval_extension (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (odd : Odd ell)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (hom : ZMod p →+* E) (x : E) :
    (fromCoefficients (castCoefficients p source.coefficient)).eval₂ hom x =
      ((shortCurve (hom (a : ZMod p))
        (hom (b : ZMod p))).preΨ (ell : ℤ)).eval x := by
  have notEven : ¬ Even (ell : ℤ) := by
    obtain ⟨k, hk⟩ := odd
    intro even
    obtain ⟨j, hj⟩ := even
    omega
  have sourceEq :
      fromCoefficients (castCoefficients p source.coefficient) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ) := by
    have coefficient := congrArg Tagged.coefficient represents
    simpa [castTagged, classicalTagged, notEven] using coefficient
  have curveMap :
      (shortCurve (a : ZMod p) (b : ZMod p)).map hom =
        shortCurve (hom (a : ZMod p)) (hom (b : ZMod p)) := by
    ext <;> simp [shortCurve]
  have mapped := congrArg (Polynomial.map hom) sourceEq
  rw [← WeierstrassCurve.map_preΨ, curveMap] at mapped
  simpa only [Polynomial.eval₂_eq_eval_map] using
    congrArg (Polynomial.eval x) mapped

/-- The entire normalized source polynomial specializes as the classical
    odd division polynomial multiplied by a nonzero field scalar. -/
theorem normalized_odd_eval_extension (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (odd : Odd ell)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial : List Int) (scalar : ZMod p)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (hom : ZMod p →+* E) (x : E) :
    (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x =
      ((shortCurve (hom (a : ZMod p))
        (hom (b : ZMod p))).preΨ (ell : ℤ)).eval x * hom scalar := by
  rw [modulusRepresentation, Polynomial.eval₂_mul, Polynomial.eval₂_C,
    source_odd_eval_extension p a b ell odd source represents hom x]

/-- A root of the unit-scaled monic host modulus is a root of the
    classical odd division polynomial in any extension field. -/
theorem normalized_odd_root_is_classical (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (odd : Odd ell)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (hom : ZMod p →+* E) (x : E)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
      hom x = 0) :
    ((shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).preΨ (ell : ℤ)).eval x = 0 := by
  rw [modulusRepresentation, Polynomial.eval₂_mul, Polynomial.eval₂_C]
    at root
  have scalarExt : hom scalar ≠ 0 := by
    simpa only [map_zero] using
      (RingHom.injective hom).ne scalarNonzero
  have rawRoot := (mul_eq_zero.mp root).resolve_right scalarExt
  rw [← source_odd_eval_extension p a b ell odd source represents hom x]
  exact rawRoot

/-- Normalization does not change the geometric root set. This is the
    bidirectional bridge needed to count classical torsion roots using the
    actual host modulus. -/
theorem normalized_odd_root_iff_classical (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (odd : Odd ell)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (hom : ZMod p →+* E) (x : E) :
    (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0 ↔
      ((shortCurve (hom (a : ZMod p))
        (hom (b : ZMod p))).preΨ (ell : ℤ)).eval x = 0 := by
  rw [normalized_odd_eval_extension p a b ell odd source represents
    initial scalar modulusRepresentation hom x]
  have scalarExt : hom scalar ≠ 0 := by
    simpa only [map_zero] using
      (RingHom.injective hom).ne scalarNonzero
  exact mul_eq_zero_iff_right scalarExt

end Cryptopals.SchoofOddRootBridge
