import SEAThreeTateKernel
import SEAThreeTateCandidateIsogeny

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The explicit integral Tate quotient candidate inherits the actual
three-point kernel from the short-model Vélu quotient. -/
namespace Cryptopals.SEAThreeTateCandidateKernel

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAThreeTateShortChange
open Cryptopals.SEAThreeActualQuotient
open Cryptopals.SEAThreeTateKernel
open Cryptopals.SEAElkiesCyclicKernel
open WeierstrassCurve.Affine
open TauCeti

private theorem degree_cast_target {F : Type*} [Field F]
    {A B D : WeierstrassCurve.Affine F} (equal : B = D)
    (psi : Isogeny A B) :
    (equal ▸ psi).degree = psi.degree := by
  cases equal
  rfl

private theorem inseparable_degree_cast_target {F : Type*} [Field F]
    {A B D : WeierstrassCurve.Affine F} (equal : B = D)
    (psi : Isogeny A B) :
    (equal ▸ psi).inseparableDegree = psi.inseparableDegree := by
  cases equal
  rfl

private theorem kernel_cast_target {F : Type*} [Field F] [DecidableEq F]
    {A B D : WeierstrassCurve.Affine F} [A.IsElliptic] (equal : B = D)
    (psi : Isogeny A B) :
    (equal ▸ psi).ker = psi.ker := by
  cases equal
  rfl

theorem tate_candidate_exact_kernel
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    letI := tate_curve_is_elliptic t discriminant
    ∃ phi : Isogeny (tateCurve t).toAffine
      (tateQuotientCandidate t).toAffine,
      phi.degree = 3 ∧ phi.inseparableDegree = 1 ∧
      phi.ker = AddSubgroup.zmultiples
        (Point.equivBaseChangeSelf (tateCurve t).toAffine
          (tateOrigin t)) := by
  let W₀ := (tateCurve t).toAffine
  letI : W₀.IsElliptic := tate_curve_is_elliptic t discriminant
  let W := shortCurve (sourceA t) (sourceB t)
  letI : W.IsElliptic := short_source_is_elliptic t two three discriminant
  let P := Point.equivBaseChangeSelf W (markedPoint t two three)
  letI := cyclicFintype P 1 (marked_base_order t two three)
  let V := veluCurve W (AddSubgroup.zmultiples P)
  letI : V.IsElliptic := inferInstance
  obtain ⟨phiShort, degreeShort, separableShort, kernelShort⟩ :=
    tate_actual_kernel t two three discriminant
  have quotient := actual_three_quotient t two three discriminant denominators
  have qAffine : V.toAffine =
      (shortCurve (targetA t) (targetB t)).toAffine := by
    exact congrArg WeierstrassCurve.toAffine quotient
  letI : (shortCurve (targetA t) (targetB t)).toAffine.IsElliptic :=
    qAffine ▸ inferInstance
  let phiTarget : Isogeny W₀
      (shortCurve (targetA t) (targetB t)).toAffine :=
    qAffine ▸ phiShort
  have targetInv : (toShortChange t)⁻¹ •
      (shortCurve (targetA t) (targetB t)).toAffine =
      (tateQuotientCandidate t).toAffine := by
    rw [← tate_target_affine_to_short t two three, inv_smul_smul]
  letI : (tateQuotientCandidate t).toAffine.IsElliptic :=
    targetInv ▸ inferInstance
  let isoOut : Isogeny (shortCurve (targetA t) (targetB t)).toAffine
      (tateQuotientCandidate t).toAffine :=
    Isogeny.variableChangeIsogeny (toShortChange t)⁻¹ targetInv
  let phi := isoOut.comp phiTarget
  have degreeTarget : phiTarget.degree = 3 := by
    exact (degree_cast_target qAffine phiShort).trans degreeShort
  have degree : phi.degree = 3 := by
    rw [Isogeny.degree_comp, Isogeny.degree_variableChangeIsogeny,
      degreeTarget, one_mul]
  have separableTarget : phiTarget.inseparableDegree = 1 := by
    exact (inseparable_degree_cast_target qAffine phiShort).trans separableShort
  have isoInsep : isoOut.inseparableDegree = 1 := by
    have product := isoOut.separableDegree_mul_inseparableDegree
    rw [Isogeny.degree_variableChangeIsogeny] at product
    exact Nat.eq_one_of_mul_eq_one_left product
  have separable : phi.inseparableDegree = 1 := by
    rw [Isogeny.inseparableDegree_comp, isoInsep,
      separableTarget, one_mul]
  let P₀ := Point.equivBaseChangeSelf W₀ (tateOrigin t)
  have memberTarget : P₀ ∈ phiTarget.ker := by
    rw [kernel_cast_target qAffine phiShort, kernelShort]
    exact ⟨1, by simp [P₀, W₀]⟩
  have member : P₀ ∈ phi.ker :=
    (Isogeny.ker_le_ker_comp isoOut phiTarget) memberTarget
  have order : addOrderOf P₀ = 3 := by
    exact ((Point.equivBaseChangeSelf W₀).addOrderOf_eq
      (tateOrigin t)).trans (tate_origin_order_three t)
  letI : Algebra.IsSeparable phi.fieldPullback.fieldRange W₀.FunctionField :=
    (Isogeny.inseparableDegree_eq_one_iff_isSeparable phi).mp separable
  have cardKernel : Nat.card phi.ker = 3 := by
    rw [phi.card_ker_eq_degree, degree]
  have subset : AddSubgroup.zmultiples P₀ ≤ phi.ker := by
    rintro Q ⟨z, rfl⟩
    exact phi.ker.zsmul_mem member z
  have kernel : phi.ker = AddSubgroup.zmultiples P₀ := by
    apply (AddSubgroup.eq_of_le_of_card_ge subset ?_).symm
    rw [cardKernel, Nat.card_zmultiples, order]
  exact ⟨phi, degree, separable, kernel⟩

end Cryptopals.SEAThreeTateCandidateKernel
