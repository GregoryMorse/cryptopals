import SEAThreeActualQuotientJ
import SEAThreeTateShortChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.VariableChange

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The eta-marked Tate model has a genuine degree-three isogeny to the
short curve whose actual quotient invariant is prescribed by the eta root. -/
namespace Cryptopals.SEAThreeTateActualIsogeny

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAThreeTateShortChange
open Cryptopals.SEAThreeActualQuotient
open Cryptopals.SEAThreeActualQuotientJ
open Cryptopals.SEAElkiesCyclicKernel
open WeierstrassCurve.Affine
open TauCeti

noncomputable def tateToShortIsogeny {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    Isogeny (tateCurve t).toAffine
      (shortCurve (sourceA t) (sourceB t)) :=
  Isogeny.variableChangeIsogeny (toShortChange t)
    (tate_affine_to_short t two three)

theorem tate_to_short_degree_one {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (tateToShortIsogeny t two three).degree = 1 := by
  exact Isogeny.degree_variableChangeIsogeny
    (toShortChange t) (tate_affine_to_short t two three)

theorem tate_has_actual_three_isogeny {F : Type*} [Field F]
    [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0) :
    let W := shortCurve (sourceA t) (sourceB t)
    letI := short_source_is_elliptic t two three discriminant
    let P := Point.equivBaseChangeSelf W (markedPoint t two three)
    letI := cyclicFintype P 1 (marked_base_order t two three)
    ∃ phi : Isogeny (tateCurve t).toAffine
      (veluCurve W (AddSubgroup.zmultiples P)).toAffine,
      phi.degree = 3 ∧ phi.inseparableDegree = 1 := by
  let W := shortCurve (sourceA t) (sourceB t)
  letI : W.IsElliptic := short_source_is_elliptic t two three discriminant
  let P := Point.equivBaseChangeSelf W (markedPoint t two three)
  letI := cyclicFintype P 1 (marked_base_order t two three)
  let phi := (veluIsogeny W (AddSubgroup.zmultiples P)).comp
    (tateToShortIsogeny t two three)
  refine ⟨phi, ?_, ?_⟩
  · rw [Isogeny.degree_comp, degree_veluIsogeny,
      tate_to_short_degree_one, Nat.mul_one,
      Nat.card_zmultiples, marked_base_order]
  · have isoInsep : (tateToShortIsogeny t two three).inseparableDegree = 1 := by
      have product :=
        (tateToShortIsogeny t two three).separableDegree_mul_inseparableDegree
      rw [tate_to_short_degree_one] at product
      exact Nat.eq_one_of_mul_eq_one_left product
    rw [Isogeny.inseparableDegree_comp,
      (veluIsogeny W (AddSubgroup.zmultiples P)).inseparableDegree_eq_one_of_isSeparable,
      isoInsep, one_mul]

end Cryptopals.SEAThreeTateActualIsogeny
