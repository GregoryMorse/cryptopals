import SEAThreeEtaCandidateIsogeny
import SEAThreeTateCandidateKernel
import SEAThreeChangePoint
import SEAVariableChangeKernel

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A noncuspidal eta root determines an explicit degree-three quotient
with an exact transported cyclic kernel on the specified source curve. -/
namespace Cryptopals.SEAThreeEtaCandidateKernel

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeEtaActualIsogeny
open Cryptopals.SEAThreeTateCandidateKernel
open Cryptopals.SEAThreeChangePoint
open Cryptopals.SEAVariableChangeKernel
open WeierstrassCurve.Affine
open TauCeti

private theorem degree_cast_source {F : Type*} [Field F]
    {A B D : WeierstrassCurve.Affine F} (equal : A = B)
    (psi : Isogeny B D) :
    (equal.symm ▸ psi : Isogeny A D).degree = psi.degree := by
  cases equal
  rfl

private theorem inseparable_degree_cast_source {F : Type*} [Field F]
    {A B D : WeierstrassCurve.Affine F} (equal : A = B)
    (psi : Isogeny B D) :
    (equal.symm ▸ psi : Isogeny A D).inseparableDegree =
      psi.inseparableDegree := by
  cases equal
  rfl

private theorem base_change_point_cast
    {F : Type*} [Field F] [DecidableEq F]
    {A B : WeierstrassCurve.Affine F}
    (equal : A = B) (P : A.Point) :
    (congrArg (fun W : WeierstrassCurve.Affine F =>
      (W⁄F).toAffine.Point) equal) ▸
        (Point.equivBaseChangeSelf A P) =
      Point.equivBaseChangeSelf B (equal ▸ P) := by
  cases equal
  rfl

private theorem point_cast_order
    {F : Type*} [Field F] [DecidableEq F]
    {A B : WeierstrassCurve.Affine F}
    [A.IsElliptic] [B.IsElliptic]
    (equal : A = B) (P : A.Point) :
    addOrderOf (equal ▸ P) = addOrderOf P := by
  cases equal
  rfl

private theorem point_cast_symm
    {F : Type*} [Field F]
    {A B : WeierstrassCurve.Affine F}
    (equal : A = B) (P : B.Point) :
    equal ▸ (equal.symm ▸ P) = P := by
  cases equal
  rfl

theorem eta_root_explicit_target_exact_kernel
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (E : WeierstrassCurve F) [E.IsElliptic]
    (h : F) (root : (relationFiber E.j).eval h = 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    ∃ t : F, ∃ discriminant : t ^ 3 - 27 ≠ 0,
      t ^ 3 = h + 27 ∧
      tateQuotientCandidateJ t discriminant = quotientJ h ∧
      ∃ C : WeierstrassCurve.VariableChange F,
      ∃ hInv : C⁻¹ • E.toAffine = (tateCurve t).toAffine,
      ∃ phi : Isogeny E.toAffine
        (tateQuotientCandidate t).toAffine,
        phi.degree = 3 ∧ phi.inseparableDegree = 1 ∧
        ∀ Q : (E.toAffine⁄F).toAffine.Point,
          Q ∈ phi.ker ↔
            (congrArg (fun W : WeierstrassCurve.Affine F =>
              (W⁄F).toAffine.Point) hInv) ▸
              ((E.toAffine.pointEquivVariableChange F C⁻¹).symm Q) ∈
                AddSubgroup.zmultiples
                  (Point.equivBaseChangeSelf (tateCurve t).toAffine
                    (tateOrigin t)) := by
  have two : (2 : F) ≠ 0 := by
    simpa using denominators 1 (by decide)
  have three : (3 : F) ≠ 0 := by
    simpa using denominators 2 (by decide)
  have constant : (729 : F) ≠ 0 := by
    have power : (729 : F) = 3 ^ 6 := by norm_num
    rw [power]
    exact pow_ne_zero 6 three
  have nonzero := eta_fiber_root_nonzero h E.j constant root
  obtain ⟨t, cube, C, hE⟩ :=
    eta_root_tate_change_with_cube E h constant root
  have discriminant : t ^ 3 - 27 ≠ 0 := by
    rw [cube]
    simpa using nonzero
  have targetJ : tateQuotientCandidateJ t discriminant =
      quotientJ h :=
    tate_quotient_candidate_j_eq_quotientJ t h cube nonzero
  letI : (tateCurve t).toAffine.IsElliptic :=
    tate_curve_is_elliptic t discriminant
  obtain ⟨phiTate, degreeTate, separableTate, kernelTate⟩ :=
    tate_candidate_exact_kernel t two three discriminant denominators
  have hEaff : C • (tateCurve t).toAffine = E.toAffine :=
    congrArg WeierstrassCurve.toAffine hE
  have hInv : C⁻¹ • E.toAffine = (tateCurve t).toAffine := by
    rw [← hEaff, inv_smul_smul]
  let phiChanged : Isogeny (C⁻¹ • E.toAffine)
      (tateQuotientCandidate t).toAffine := hInv.symm ▸ phiTate
  let isoE : Isogeny E.toAffine (C⁻¹ • E.toAffine) :=
    Isogeny.variableChangeIsogeny C⁻¹ rfl
  let phi := phiChanged.comp isoE
  have degreeChanged : phiChanged.degree = 3 :=
    (degree_cast_source hInv phiTate).trans degreeTate
  have degree : phi.degree = 3 := by
    rw [Isogeny.degree_comp, degreeChanged,
      Isogeny.degree_variableChangeIsogeny, Nat.mul_one]
  have separableChanged : phiChanged.inseparableDegree = 1 :=
    (inseparable_degree_cast_source hInv phiTate).trans separableTate
  have isoInsep : isoE.inseparableDegree = 1 := by
    have product := isoE.separableDegree_mul_inseparableDegree
    rw [Isogeny.degree_variableChangeIsogeny] at product
    exact Nat.eq_one_of_mul_eq_one_left product
  have separable : phi.inseparableDegree = 1 := by
    rw [Isogeny.inseparableDegree_comp,
      separableChanged, isoInsep, one_mul]
  refine ⟨t, discriminant, cube, targetJ, C, hInv,
    phi, degree, separable, ?_⟩
  intro Q
  rw [mem_kernel_comp_change_iff_equiv E.toAffine C⁻¹
    (tateQuotientCandidate t).toAffine phiChanged Q]
  rw [mem_kernel_cast_source_iff hInv phiTate
    ((E.toAffine.pointEquivVariableChange F C⁻¹).symm Q), kernelTate]

/-- The exact transported kernel is generated by a concrete order-three
point on the original source, rather than merely described by membership
after changing coordinates. -/
theorem eta_root_explicit_target_generated_kernel
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (E : WeierstrassCurve F) [E.IsElliptic]
    (h : F) (root : (relationFiber E.j).eval h = 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    ∃ t : F, ∃ discriminant : t ^ 3 - 27 ≠ 0,
      t ^ 3 = h + 27 ∧
      tateQuotientCandidateJ t discriminant = quotientJ h ∧
      ∃ P : E.toAffine.Point, addOrderOf P = 3 ∧
      ∃ phi : Isogeny E.toAffine
        (tateQuotientCandidate t).toAffine,
        phi.degree = 3 ∧ phi.inseparableDegree = 1 ∧
        phi.ker = AddSubgroup.zmultiples
          (Point.equivBaseChangeSelf E.toAffine P) := by
  obtain ⟨t, discriminant, cube, targetJ, C, hInv,
    phi, degree, separable, membership⟩ :=
    eta_root_explicit_target_exact_kernel E h root denominators
  let I := E.toAffine
  let T := (tateCurve t).toAffine
  letI : I.IsElliptic := inferInstance
  letI : T.IsElliptic := tate_curve_is_elliptic t discriminant
  letI : (tateQuotientCandidate t).toAffine.IsElliptic :=
    tate_quotient_candidate_is_elliptic t discriminant
  let changed := C⁻¹ • I
  let ePoint := Point.addEquivVariableChange I C⁻¹
  let eBase := I.pointEquivVariableChange F C⁻¹
  let Pchanged : (C⁻¹ • E.toAffine).Point :=
    hInv.symm ▸ tateOrigin t
  let P := ePoint Pchanged
  have orderChanged : addOrderOf Pchanged = 3 := by
    exact (point_cast_order hInv.symm (tateOrigin t)).trans
      (tate_origin_order_three t)
  have order : addOrderOf P = 3 := by
    exact (ePoint.addOrderOf_eq Pchanged).trans orderChanged
  let Pbase := Point.equivBaseChangeSelf I P
  have eBasePoint : eBase.symm Pbase =
      Point.equivBaseChangeSelf changed Pchanged := by
    apply eBase.injective
    rw [eBase.apply_symm_apply]
    exact (point_change_commutes_self_base_change I C⁻¹ Pchanged).symm
  have castPoint :
      (congrArg (fun W : WeierstrassCurve.Affine F =>
        (W⁄F).toAffine.Point) hInv) ▸
          (eBase.symm Pbase) =
        Point.equivBaseChangeSelf T (tateOrigin t) := by
    rw [eBasePoint, base_change_point_cast hInv Pchanged]
    exact congrArg (Point.equivBaseChangeSelf T)
      (point_cast_symm hInv (tateOrigin t))
  have member : Pbase ∈ phi.ker := by
    rw [membership Pbase, castPoint]
    exact ⟨1, by simp [T]⟩
  letI : Algebra.IsSeparable phi.fieldPullback.fieldRange I.FunctionField :=
    (Isogeny.inseparableDegree_eq_one_iff_isSeparable phi).mp separable
  have cardKernel : Nat.card phi.ker = 3 := by
    rw [phi.card_ker_eq_degree, degree]
  have subset : AddSubgroup.zmultiples Pbase ≤ phi.ker := by
    rintro Q ⟨z, rfl⟩
    exact phi.ker.zsmul_mem member z
  have orderBase : addOrderOf Pbase = 3 :=
    ((Point.equivBaseChangeSelf I).addOrderOf_eq P).trans order
  have kernel : phi.ker = AddSubgroup.zmultiples Pbase := by
    apply (AddSubgroup.eq_of_le_of_card_ge subset ?_).symm
    rw [cardKernel, Nat.card_zmultiples, orderBase]
  exact ⟨t, discriminant, cube, targetJ, P, order,
    phi, degree, separable, kernel⟩

end Cryptopals.SEAThreeEtaCandidateKernel
