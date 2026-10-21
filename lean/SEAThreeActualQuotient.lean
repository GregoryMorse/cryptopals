import SEAThreeShortVelu
import SEAVeluGenericActualTargetCurve

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The marked level-three point yields the actual normalized Vélu quotient,
not merely a Weierstrass curve with the expected `j`-invariant. -/
namespace Cryptopals.SEAThreeActualQuotient

open Cryptopals.QuadraticTwistCount
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAElkiesCyclicKernel
open Cryptopals.SEAVeluGenericActualTargetCurve
open WeierstrassCurve.Affine

theorem marked_base_order {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    addOrderOf (Point.equivBaseChangeSelf
      (shortCurve (sourceA t) (sourceB t))
      (markedPoint t two three)) = 2 * 1 + 1 := by
  simpa using ((Point.equivBaseChangeSelf
    (shortCurve (sourceA t) (sourceB t))).addOrderOf_eq
      (markedPoint t two three)).trans
        (marked_point_order_three t two three)

theorem actual_three_quotient {F : Type*} [Field F] [DecidableEq F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (discriminant : t ^ 3 - 27 ≠ 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    let W := shortCurve (sourceA t) (sourceB t)
    letI := short_source_is_elliptic t two three discriminant
    let P := Point.equivBaseChangeSelf W (markedPoint t two three)
    letI := cyclicFintype P 1 (marked_base_order t two three)
    veluCurve W (AddSubgroup.zmultiples P) =
      shortCurve (targetA t) (targetB t) := by
  let W := shortCurve (sourceA t) (sourceB t)
  letI : W.IsElliptic := short_source_is_elliptic t two three discriminant
  let P := Point.equivBaseChangeSelf W (markedPoint t two three)
  have order : addOrderOf P = 2 * 1 + 1 :=
    marked_base_order t two three
  letI := cyclicFintype P 1 order
  have target := actual_velu_curve_eq_root_sum_target_at_limit
    (sourceA t) (sourceB t) P 1 7 (by omega) order two denominators
  simpa [halfPoint, P, W, markedPoint,
    target_a_from_velu_sum t two three,
    target_b_from_velu_sum t two three] using target

end Cryptopals.SEAThreeActualQuotient
