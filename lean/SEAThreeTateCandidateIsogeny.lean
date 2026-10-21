import SEAThreeTateActualIsogeny
import SEAThreeActualQuotient
import SEAThreeTateShortChange

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The degree-three isogeny on the Tate model lands in the explicit
integral Vélu target candidate, rather than only a curve of the same `j`. -/
namespace Cryptopals.SEAThreeTateCandidateIsogeny

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAThreeTateShortChange
open Cryptopals.SEAThreeActualQuotient
open Cryptopals.SEAThreeTateActualIsogeny
open Cryptopals.SEAElkiesCyclicKernel
open WeierstrassCurve.Affine
open TauCeti

private theorem degree_cast_target {F : Type*} [Field F]
    {A B D : WeierstrassCurve.Affine F} (equal : B = D)
    (phi : Isogeny A B) :
    (equal ▸ phi).degree = phi.degree := by
  cases equal
  rfl

private theorem inseparable_degree_cast_target {F : Type*} [Field F]
    {A B D : WeierstrassCurve.Affine F} (equal : B = D)
    (phi : Isogeny A B) :
    (equal ▸ phi).inseparableDegree = phi.inseparableDegree := by
  cases equal
  rfl

theorem tate_has_actual_candidate_isogeny {F : Type*} [Field F]
    [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    ∃ phi : Isogeny (tateCurve t).toAffine
      (tateQuotientCandidate t).toAffine,
      phi.degree = 3 ∧ phi.inseparableDegree = 1 := by
  let W := shortCurve (sourceA t) (sourceB t)
  letI : W.IsElliptic := short_source_is_elliptic t two three discriminant
  let P := Point.equivBaseChangeSelf W (markedPoint t two three)
  letI := cyclicFintype P 1 (marked_base_order t two three)
  obtain ⟨phiShort, degreeShort, separableShort⟩ :=
    tate_has_actual_three_isogeny t two three discriminant
  have quotient := actual_three_quotient t two three discriminant denominators
  have qAffine : (veluCurve W (AddSubgroup.zmultiples P)).toAffine =
      (shortCurve (targetA t) (targetB t)).toAffine := by
    exact congrArg WeierstrassCurve.toAffine quotient
  let phiTarget : Isogeny (tateCurve t).toAffine
      (shortCurve (targetA t) (targetB t)).toAffine :=
    qAffine ▸ phiShort
  have targetInv : (toShortChange t)⁻¹ •
      (shortCurve (targetA t) (targetB t)).toAffine =
      (tateQuotientCandidate t).toAffine := by
    rw [← tate_target_affine_to_short t two three, inv_smul_smul]
  let isoOut : Isogeny (shortCurve (targetA t) (targetB t)).toAffine
      (tateQuotientCandidate t).toAffine :=
    Isogeny.variableChangeIsogeny (toShortChange t)⁻¹ targetInv
  let phi := isoOut.comp phiTarget
  refine ⟨phi, ?_, ?_⟩
  · have degreeTarget : phiTarget.degree = 3 := by
      exact (degree_cast_target qAffine phiShort).trans degreeShort
    rw [Isogeny.degree_comp,
      Isogeny.degree_variableChangeIsogeny, degreeTarget, one_mul]
  · have separableTarget : phiTarget.inseparableDegree = 1 := by
      exact (inseparable_degree_cast_target qAffine phiShort).trans separableShort
    have isoInsep : isoOut.inseparableDegree = 1 := by
      have product := isoOut.separableDegree_mul_inseparableDegree
      rw [Isogeny.degree_variableChangeIsogeny] at product
      exact Nat.eq_one_of_mul_eq_one_left product
    rw [Isogeny.inseparableDegree_comp,
      isoInsep, separableTarget, one_mul]

end Cryptopals.SEAThreeTateCandidateIsogeny
