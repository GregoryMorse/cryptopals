import QuadraticTwistCount
import QuadraticTwistLadder
import ConcreteCurveBase
import ConcreteCurveBaseOrder
import ConcreteChallenge60Sign
import Solution8_60
import Mathlib.NumberTheory.LegendreSymbol.QuadraticChar.GaussSum

/-! The Challenge 60 host uses the first nonsquare, 2, to represent the
    quadratic twist. The generic finite-field count is specialized here to
    the published prime and the actual short-Weierstrass curve. -/
namespace Cryptopals.ConcreteChallenge60TwistCount

open Cryptopals.ConcreteCurve
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
set_option maxRecDepth 100000
set_option maxHeartbeats 0

theorem two_is_nonsquare : quadraticChar F (2 : F) = -1 := by
  apply quadraticChar_neg_one_iff_not_isSquare.mpr
  rw [FiniteField.isSquare_two_iff]
  have card : Fintype.card F = 233970423115425145524320034830162017933 :=
    ZMod.card _
  rw [card]
  omega

theorem field_is_odd : ringChar F ≠ 2 := by
  exact (ZMod.ringChar_zmod_n 233970423115425145524320034830162017933).substr
    (by decide)

theorem twist_elliptic :
    (shortCurve ((-95051 : F) * 2 ^ 2) ((11279326 : F) * 2 ^ 3)).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

attribute [instance] twist_elliptic

theorem published_montgomery_shift : (3 : F) * 178 = 534 := by
  norm_num

theorem published_short_a : shortA (178 : F) = -95051 := by
  norm_num [shortA]

theorem published_short_b : shortB (178 : F) = 11279326 := by
  norm_num [shortB]

theorem published_twist_curve_eq :
    shortCurve (shortA (178 : F) * 2 ^ 2)
        (shortB (178 : F) * 2 ^ 3) =
      shortCurve ((-95051 : F) * 2 ^ 2)
        ((11279326 : F) * 2 ^ 3) := by
  rw [published_short_a, published_short_b]

theorem shifted_twist_elliptic :
    (shortCurve (shortA (178 : F) * 2 ^ 2)
      (shortB (178 : F) * 2 ^ 3)).IsElliptic := by
  rw [published_twist_curve_eq]
  exact twist_elliptic

attribute [instance] shifted_twist_elliptic

/-- The published `A = 534`, shift `178`, and twist multiplier `2` satisfy
    the Mathlib-group versus host-projective doubling identity for every
    finite twist point, including a vertical tangent. -/
theorem published_twist_double_groupX (u v : F)
    (on_twist : v ^ 2 = 2 * Cryptopals.MontgomeryLadder.rhs 534 u)
    (point : (shortCurve (shortA (178 : F) * 2 ^ 2)
      (shortB (178 : F) * 2 ^ 3)).Nonsingular
        (2 * (u + 178)) (2 * v)) :
    (shortGroupX (shortA (178 : F) * 2 ^ 2)
      (shortB (178 : F) * 2 ^ 3)
      (WeierstrassCurve.Affine.Point.some _ _ point +
        WeierstrassCurve.Affine.Point.some _ _ point)).map
          (fun x => x / 2 - 178) =
      Cryptopals.MontgomeryLadder.projectiveX
        (Cryptopals.MontgomeryLadder.doubleXZ 534 (u, 1)) := by
  have on_twist' : v ^ 2 = (2 : F) *
      Cryptopals.MontgomeryLadder.rhs (3 * 178) u := by
    simpa only [published_montgomery_shift] using on_twist
  have bridge := scaled_twist_double_groupX_all (178 : F) 2 u v
    (by decide) (Ring.two_ne_zero field_is_odd)
    on_twist' point
  simpa only [published_montgomery_shift] using bridge

/-- The actual Challenge 60 twist coefficients also satisfy the regular
    differential-addition step against Mathlib's elliptic group. -/
theorem published_twist_differential_add_groupX
    (u₁ v₁ u₂ v₂ : F)
    (left_on : v₁ ^ 2 = 2 * Cryptopals.MontgomeryLadder.rhs 534 u₁)
    (right_on : v₂ ^ 2 = 2 * Cryptopals.MontgomeryLadder.rhs 534 u₂)
    (distinct : u₁ ≠ u₂)
    (anti_nonzero :
      twistAntiChordNumerator 534 2 u₁ v₁ u₂ v₂ ≠ 0)
    (left : (shortCurve (shortA (178 : F) * 2 ^ 2)
      (shortB (178 : F) * 2 ^ 3)).Nonsingular
        (2 * (u₁ + 178)) (2 * v₁))
    (right : (shortCurve (shortA (178 : F) * 2 ^ 2)
      (shortB (178 : F) * 2 ^ 3)).Nonsingular
        (2 * (u₂ + 178)) (2 * v₂)) :
    let differenceU := twistAntiChordNumerator 534 2 u₁ v₁ u₂ v₂ /
      (2 * (u₂ - u₁) ^ 2)
    Cryptopals.MontgomeryLadder.projectiveX
        (Cryptopals.MontgomeryLadder.differentialAddXZ differenceU
          (u₁, 1) (u₂, 1)) =
      (shortGroupX (shortA (178 : F) * 2 ^ 2)
        (shortB (178 : F) * 2 ^ 3)
        (WeierstrassCurve.Affine.Point.some _ _ left +
          WeierstrassCurve.Affine.Point.some _ _ right)).map
            (fun x => x / 2 - 178) := by
  have left_on' : v₁ ^ 2 = (2 : F) *
      Cryptopals.MontgomeryLadder.rhs (3 * 178) u₁ := by
    simpa only [published_montgomery_shift] using left_on
  have right_on' : v₂ ^ 2 = (2 : F) *
      Cryptopals.MontgomeryLadder.rhs (3 * 178) u₂ := by
    simpa only [published_montgomery_shift] using right_on
  have anti_nonzero' :
      twistAntiChordNumerator (3 * (178 : F)) 2 u₁ v₁ u₂ v₂ ≠ 0 := by
    simpa only [published_montgomery_shift] using anti_nonzero
  have bridge := twist_differentialAddXZ_projectiveX_eq_groupX
    (178 : F) 2 u₁ v₁ u₂ v₂ (by decide) left_on' right_on'
    distinct anti_nonzero' left right
  simpa only [published_montgomery_shift] using bridge

theorem actual_curve_and_twist_order_sum :
    Nat.card (curve 11279326).Point +
      Nat.card (shortCurve ((-95051 : F) * 2 ^ 2)
        ((11279326 : F) * 2 ^ 3)).Point =
        2 * 233970423115425145524320034830162017933 + 2 := by
  let : (shortCurve (-95051 : F) 11279326).IsElliptic := base_elliptic
  change Nat.card (shortCurve (-95051 : F) 11279326).Point +
    Nat.card (shortCurve ((-95051 : F) * 2 ^ 2)
      ((11279326 : F) * 2 ^ 3)).Point = _
  have pair := paired_short_curve_card (2 : F) (-95051 : F) 11279326
    field_is_odd two_is_nonsquare (by decide)
  have field_card : Fintype.card F = 233970423115425145524320034830162017933 := by
    exact ZMod.card _
  rw [field_card] at pair
  exact pair

/-- Once the independent base-order certificate is supplied its finite-field
    point-count interval, the exact host twist order follows from the proved
    curve-and-twist count. The interval is the remaining analytic premise. -/
theorem actual_twist_order_of_base_order
    (base_order : Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944) :
    Nat.card (shortCurve ((-95051 : F) * 2 ^ 2)
      ((11279326 : F) * 2 ^ 3)).Point =
        233970423115425145549737651362517029924 := by
  have sum := actual_curve_and_twist_order_sum
  omega

theorem actual_twist_order_from_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017934 : ℝ) -
        (Nat.card (curve 11279326).Point : ℝ)| <
          15 * Real.sqrt
            (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (shortCurve ((-95051 : F) * 2 ^ 2)
      ((11279326 : F) * 2 ^ 3)).Point =
        233970423115425145549737651362517029924 := by
  exact actual_twist_order_of_base_order
    (base_order_from_stepanov_bound hbound)

/-- Every coordinate rejected by the host's base-curve square test has a
    genuine lift on the concrete scaled twist at its host-computed x value. -/
theorem rejected_base_coordinate_lifts_on_twist (u : F)
    (no_base : ¬ ∃ y : F,
      y ^ 2 = Cryptopals.MontgomeryLadder.rhs 534 u) :
    ∃ y : F, y ^ 2 =
      (2 * (u + 178)) ^ 3 +
        ((-95051 : F) * 2 ^ 2) * (2 * (u + 178)) +
          (11279326 : F) * 2 ^ 3 := by
  obtain ⟨y, hy⟩ := twist_lift_of_no_base_lift (2 : F)
    (Cryptopals.MontgomeryLadder.rhs 534 u)
    field_is_odd two_is_nonsquare no_base
  refine ⟨2 * y, ?_⟩
  have shift := Cryptopals.ConcreteChallenge60Sign.published_coordinate_shift u
  calc
    (2 * y) ^ 2 = 4 * y ^ 2 := by ring
    _ = 4 * (2 * Cryptopals.MontgomeryLadder.rhs 534 u) := by rw [hy]
    _ = 4 * (2 * ((u + 178) ^ 3 - 95051 * (u + 178) + 11279326)) := by
      rw [shift]
    _ = (2 * (u + 178)) ^ 3 +
        ((-95051 : F) * 2 ^ 2) * (2 * (u + 178)) +
          (11279326 : F) * 2 ^ 3 := by ring

end Cryptopals.ConcreteChallenge60TwistCount
