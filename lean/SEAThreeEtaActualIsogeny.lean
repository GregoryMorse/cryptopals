import SEAThreeTateActualIsogeny
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.VariableChange

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A noncuspidal level-three eta root on any elliptic source over an
algebraically closed field yields an actual degree-three isogeny whose
target has the prescribed eta quotient invariant. -/
namespace Cryptopals.SEAThreeEtaActualIsogeny

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAThreeActualQuotient
open Cryptopals.SEAThreeActualQuotientJ
open Cryptopals.SEAThreeTateActualIsogeny
open Cryptopals.SEAElkiesCyclicKernel
open WeierstrassCurve.Affine
open TauCeti

theorem eta_root_tate_change_with_cube
    {F : Type*} [Field F] [IsAlgClosed F]
    (E : WeierstrassCurve F) [E.IsElliptic]
    (h : F) (constant : (729 : F) ≠ 0)
    (root : (relationFiber E.j).eval h = 0) :
    ∃ t : F, t ^ 3 = h + 27 ∧
      ∃ C : WeierstrassCurve.VariableChange F,
        C • tateCurve t = E :=
  eta_root_matches_source_with_cube E h constant root

theorem eta_root_has_actual_three_isogeny
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (E : WeierstrassCurve F) [E.IsElliptic]
    (h : F) (root : (relationFiber E.j).eval h = 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    ∃ V : WeierstrassCurve F, ∃ smooth : V.IsElliptic,
      letI := smooth
      V.j = quotientJ h ∧
        ∃ phi : Isogeny E.toAffine V.toAffine,
          phi.degree = 3 ∧ phi.inseparableDegree = 1 := by
  have two : (2 : F) ≠ 0 := by
    simpa using denominators 1 (by decide)
  have three : (3 : F) ≠ 0 := by
    simpa using denominators 2 (by decide)
  have constant : (729 : F) ≠ 0 := by
    have power : (729 : F) = 3 ^ 6 := by norm_num
    rw [power]
    exact pow_ne_zero 6 three
  obtain ⟨t, cube, C, hE⟩ :=
    eta_root_tate_change_with_cube E h constant root
  have disc : t ^ 3 - 27 ≠ 0 := by
    rw [cube]
    exact sub_ne_zero.mpr (by simpa using eta_fiber_root_nonzero h E.j constant root)
  let W := shortCurve (sourceA t) (sourceB t)
  letI : W.IsElliptic := short_source_is_elliptic t two three disc
  let P := Point.equivBaseChangeSelf W (markedPoint t two three)
  letI := cyclicFintype P 1 (marked_base_order t two three)
  let V := veluCurve W (AddSubgroup.zmultiples P)
  letI : V.IsElliptic := inferInstance
  have targetJ : V.j = quotientJ h :=
    actual_three_quotient_j t h cube two three
      (eta_fiber_root_nonzero h E.j constant root) denominators
  obtain ⟨phiTate, degreeTate, separableTate⟩ :=
    tate_has_actual_three_isogeny t two three disc
  have hEaff : C • (tateCurve t).toAffine = E.toAffine :=
    congrArg WeierstrassCurve.toAffine hE
  have hInv : C⁻¹ • E.toAffine = (tateCurve t).toAffine := by
    rw [← hEaff, inv_smul_smul]
  let isoE : Isogeny E.toAffine (tateCurve t).toAffine :=
    Isogeny.variableChangeIsogeny C⁻¹ hInv
  let phi : Isogeny E.toAffine V.toAffine := phiTate.comp isoE
  refine ⟨V, inferInstance, targetJ, phi, ?_, ?_⟩
  · rw [Isogeny.degree_comp, degreeTate,
      Isogeny.degree_variableChangeIsogeny, Nat.mul_one]
  · have isoInsep : isoE.inseparableDegree = 1 := by
      have product := isoE.separableDegree_mul_inseparableDegree
      rw [Isogeny.degree_variableChangeIsogeny] at product
      exact Nat.eq_one_of_mul_eq_one_left product
    rw [Isogeny.inseparableDegree_comp, separableTate, isoInsep, one_mul]

end Cryptopals.SEAThreeEtaActualIsogeny
