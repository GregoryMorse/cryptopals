import SchoofProjectiveGroup
import QuadraticTwistCount
import MathlibCurveOrder
import Mathlib.GroupTheory.Perm.Cycle.Type

/-! A rational three-division root with nonsquare curve right-hand side
    yields a rational order-three point on its quadratic twist. -/
namespace Cryptopals.SEAThreeTwistBridge

open Cryptopals.SchoofTorsionRing
open Cryptopals.QuadraticTwistCount

theorem hostPsi3_twist_scale
    {K : Type*} [Field K]
    (a b d x : K) :
    (hostPsi3 (a * d ^ 2) (b * d ^ 3)).eval (d * x) =
      d ^ 4 * (hostPsi3 a b).eval x := by
  rw [hostPsi3_eval, hostPsi3_eval]
  ring

set_option linter.style.haveILetI false in
theorem three_dvd_curve_order_implies_psi3_root
    {K : Type*} [Field K] [Finite K] [DecidableEq K]
    (a b : K) [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (two : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (divides : 3 ∣ Nat.card
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Point) :
    ∃ x : K, (hostPsi3 a b).eval x = 0 := by
  letI : Finite (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    Cryptopals.CurveOrderBridge.finite_curve_points _
  obtain ⟨point, order⟩ :=
    exists_prime_addOrderOf_dvd_card' 3 divides
  cases point with
  | zero =>
      change addOrderOf (0 :
        (Cryptopals.QuadraticTwistCount.shortCurve a b).Point) = 3 at order
      norm_num at order
  | some x y positive =>
      refine ⟨x, ?_⟩
      have killed : 3 •
          (WeierstrassCurve.Affine.Point.some x y positive :
            (Cryptopals.QuadraticTwistCount.shortCurve a b).Point) = 0 := by
        rw [← order]
        exact addOrderOf_nsmul_eq_zero _
      exact (Cryptopals.SchoofProjectiveGroup.hostPsi3_root_iff_three_torsion_full
        a b x y positive two nonsingular).mpr killed

theorem twist_root_to_base_root
    {K : Type*} [Field K]
    (a b d xTwist : K) (dNonzero : d ≠ 0)
    (root : (hostPsi3 (a * d ^ 2) (b * d ^ 3)).eval xTwist = 0) :
    (hostPsi3 a b).eval (xTwist / d) = 0 := by
  have scaled := hostPsi3_twist_scale a b d (xTwist / d)
  rw [mul_div_cancel₀ xTwist dNonzero, root] at scaled
  exact (mul_eq_zero.mp scaled.symm).resolve_left
    (pow_ne_zero _ dNonzero)

theorem twist_discriminant_scale
    {K : Type*} [Field K]
    (a b d : K) :
    4 * (a * d ^ 2) ^ 3 + 27 * (b * d ^ 3) ^ 2 =
      d ^ 6 * (4 * a ^ 3 + 27 * b ^ 2) := by
  ring

theorem twist_isElliptic
    {K : Type*} [Field K]
    (a b d : K) (two : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (dNonzero : d ≠ 0) :
    (Cryptopals.QuadraticTwistCount.shortCurve
      (a * d ^ 2) (b * d ^ 3)).IsElliptic := by
  have delta :
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a * d ^ 2) (b * d ^ 3)).Δ =
        -16 * (4 * (a * d ^ 2) ^ 3 + 27 * (b * d ^ 3) ^ 2) := by
    simp [Cryptopals.QuadraticTwistCount.shortCurve,
      WeierstrassCurve.Δ, WeierstrassCurve.b₂,
      WeierstrassCurve.b₄, WeierstrassCurve.b₆,
      WeierstrassCurve.b₈]
    ring
  refine ⟨?_⟩
  rw [delta, twist_discriminant_scale]
  apply isUnit_iff_ne_zero.mpr
  have sixteenNonzero : (16 : K) ≠ 0 := by
    simpa only [show (2 : K) ^ 4 = 16 by norm_num] using
      pow_ne_zero 4 two
  exact mul_ne_zero (neg_ne_zero.mpr sixteenNonzero)
    (mul_ne_zero (pow_ne_zero _ dNonzero) nonsingular)

set_option linter.style.haveILetI false in
/-- Taking the twist parameter to be the nonzero curve right-hand side
    makes the twisted ordinate its square. No square-root choice is needed. -/
theorem rational_twist_three_torsion_from_root
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K) (two : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (hostPsi3 a b).eval x = 0)
    (d : K) (dDef : d = x ^ 3 + a * x + b) (dNonzero : d ≠ 0) :
    ∃ positive : (Cryptopals.QuadraticTwistCount.shortCurve
      (a * d ^ 2) (b * d ^ 3)).Nonsingular
        (d * x) (d ^ 2),
      addOrderOf (WeierstrassCurve.Affine.Point.some
        (d * x) (d ^ 2) positive) = 3 := by
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
    (a * d ^ 2) (b * d ^ 3)).IsElliptic :=
      twist_isElliptic a b d two nonsingular dNonzero
  have scaledNonsingular :
      4 * (a * d ^ 2) ^ 3 + 27 * (b * d ^ 3) ^ 2 ≠ 0 := by
    rw [twist_discriminant_scale]
    exact mul_ne_zero (pow_ne_zero _ dNonzero) nonsingular
  have equation : (Cryptopals.QuadraticTwistCount.shortCurve
      (a * d ^ 2) (b * d ^ 3)).Equation
      (d * x) (d ^ 2) := by
    rw [(Cryptopals.QuadraticTwistCount.shortCurve
      (a * d ^ 2) (b * d ^ 3)).equation_iff]
    simp only [Cryptopals.QuadraticTwistCount.shortCurve,
      zero_mul, add_zero]
    rw [dDef]
    ring
  have positive :=
    (Cryptopals.QuadraticTwistCount.shortCurve
      (a * d ^ 2) (b * d ^ 3)).equation_iff_nonsingular.mp equation
  refine ⟨positive, ?_⟩
  apply Cryptopals.SchoofProjectiveGroup.hostPsi3_root_exact_order_three
    (a * d ^ 2) (b * d ^ 3) (d * x) (d ^ 2)
    positive two scaledNonsingular
  rw [hostPsi3_twist_scale, root, mul_zero]

theorem rational_twist_order_divisible_by_three
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K) (two : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (hostPsi3 a b).eval x = 0)
    (d : K) (dDef : d = x ^ 3 + a * x + b) (dNonzero : d ≠ 0) :
    3 ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a * d ^ 2) (b * d ^ 3)).Point := by
  obtain ⟨positive, order⟩ :=
    rational_twist_three_torsion_from_root
      a b x two nonsingular root d dDef dNonzero
  have dvd := addOrderOf_dvd_natCard
    (WeierstrassCurve.Affine.Point.some (d * x) (d ^ 2) positive)
  simpa only [order] using dvd

set_option linter.style.haveILetI false in
theorem negative_root_base_order_mod_three
    {K : Type*} [Field K] [Fintype K] [DecidableEq K]
    (a b x : K) (two : (2 : K) ≠ 0)
    (odd : ringChar K ≠ 2)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (hostPsi3 a b).eval x = 0)
    (d : K) (dDef : d = x ^ 3 + a * x + b) (dNonzero : d ≠ 0)
    (nonsquare : quadraticChar K d = -1) :
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve a b).Point : ZMod 3) =
      ((2 * Fintype.card K + 2 : ℕ) : ZMod 3) := by
  letI : (Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic := by
    simpa using twist_isElliptic a b 1 two nonsingular one_ne_zero
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
    (a * d ^ 2) (b * d ^ 3)).IsElliptic :=
      twist_isElliptic a b d two nonsingular dNonzero
  have twistDiv := rational_twist_order_divisible_by_three
    a b x two nonsingular root d dDef dNonzero
  have twistZero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a * d ^ 2) (b * d ^ 3)).Point : ZMod 3) = 0 :=
    (ZMod.natCast_eq_zero_iff _ _).mpr twistDiv
  have pair := paired_short_curve_card d a b odd nonsquare dNonzero
  have castPair := congrArg (fun n : ℕ => (n : ZMod 3)) pair
  push_cast at castPair
  rw [twistZero, add_zero] at castPair
  simpa only [Nat.cast_add, Nat.cast_mul, Nat.cast_ofNat] using castPair

theorem negative_euler_root_base_order_mod_three
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (x : ZMod p)
    (root : (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x = 0)
    (negativeSign :
      (x ^ 3 + (a : ZMod p) * x + (b : ZMod p)) ^
        ((p - 1) / 2) = -1) :
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point : ZMod 3) =
      ((2 * p + 2 : ℕ) : ZMod 3) := by
  let d : ZMod p := x ^ 3 + (a : ZMod p) * x + (b : ZMod p)
  have two : (2 : ZMod p) ≠ 0 :=
    ZMod.prime_ne_zero p 2 (by omega)
  have exponentPositive : 0 < (p - 1) / 2 := by omega
  have dNonzero : d ≠ 0 := by
    intro zero
    change d ^ ((p - 1) / 2) = -1 at negativeSign
    rw [zero, zero_pow exponentPositive.ne'] at negativeSign
    have minusNe : (-1 : ZMod p) ≠ 0 := neg_ne_zero.mpr one_ne_zero
    exact minusNe negativeSign.symm
  have odd : ringChar (ZMod p) ≠ 2 := by
    exact (ZMod.ringChar_zmod_n p).substr (by omega)
  have parity : p % 2 = 1 :=
    (Nat.Prime.mod_two_eq_one_iff_ne_two Fact.out).mpr (by omega)
  have half : p / 2 = (p - 1) / 2 := by omega
  have power : d ^ (Fintype.card (ZMod p) / 2) = -1 := by
    rw [ZMod.card, half]
    exact negativeSign
  have powerNeOne : d ^ (Fintype.card (ZMod p) / 2) ≠ 1 := by
    rw [power]
    intro eq
    apply two
    linear_combination -eq
  have nonsquare : quadraticChar (ZMod p) d = -1 := by
    rw [quadraticChar_eq_pow_of_char_ne_two odd dNonzero]
    have notOne : d ^ (p / 2) ≠ 1 := by
      simpa only [ZMod.card] using powerNeOne
    simp [notOne]
  have generic := negative_root_base_order_mod_three
    (a : ZMod p) (b : ZMod p) x two odd nonsingular
    root d rfl dNonzero nonsquare
  simpa only [ZMod.card] using generic

set_option linter.style.haveILetI false in
theorem rootless_order_mod_three_of_field_card_one
    {K : Type*} [Field K] [Fintype K] [DecidableEq K]
    (a b : K) (two : (2 : K) ≠ 0)
    (odd : ringChar K ≠ 2)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (noRoot : ∀ x : K, (hostPsi3 a b).eval x ≠ 0)
    (cardOne : Fintype.card K % 3 = 1) :
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve a b).Point : ZMod 3) =
      2 := by
  obtain ⟨d, nonsquare⟩ := quadraticChar_exists_neg_one odd
  have dNonzero : d ≠ 0 := by
    intro zero
    subst d
    simp at nonsquare
  letI : (Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic := by
    simpa using twist_isElliptic a b 1 two nonsingular one_ne_zero
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
    (a * d ^ 2) (b * d ^ 3)).IsElliptic :=
      twist_isElliptic a b d two nonsingular dNonzero
  have baseNotDiv : ¬3 ∣ Nat.card
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Point := by
    intro divides
    obtain ⟨x, root⟩ := three_dvd_curve_order_implies_psi3_root
      a b two nonsingular divides
    exact noRoot x root
  have twistNonsingular :
      4 * (a * d ^ 2) ^ 3 + 27 * (b * d ^ 3) ^ 2 ≠ 0 := by
    rw [twist_discriminant_scale]
    exact mul_ne_zero (pow_ne_zero _ dNonzero) nonsingular
  have twistNotDiv : ¬3 ∣ Nat.card
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a * d ^ 2) (b * d ^ 3)).Point := by
    intro divides
    obtain ⟨x, root⟩ := three_dvd_curve_order_implies_psi3_root
      (a * d ^ 2) (b * d ^ 3) two twistNonsingular divides
    exact noRoot (x / d) (twist_root_to_base_root a b d x dNonzero root)
  have baseNonzero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :
        ZMod 3) ≠ 0 := by
    intro zero
    exact baseNotDiv ((ZMod.natCast_eq_zero_iff _ _).mp zero)
  have twistNonzero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a * d ^ 2) (b * d ^ 3)).Point : ZMod 3) ≠ 0 := by
    intro zero
    exact twistNotDiv ((ZMod.natCast_eq_zero_iff _ _).mp zero)
  have pair := paired_short_curve_card d a b odd nonsquare dNonzero
  have castPair := congrArg (fun n : ℕ => (n : ZMod 3)) pair
  push_cast at castPair
  have cardCast : (Fintype.card K : ZMod 3) = 1 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_one_eq_one_mod, cardOne]
  have cases : ∀ value : ZMod 3,
      value = 0 ∨ value = 1 ∨ value = 2 := by decide
  rcases cases (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      a b).Point : ZMod 3) with baseZero | baseOne | baseTwo
  · exact (baseNonzero baseZero).elim
  · rcases cases (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a * d ^ 2) (b * d ^ 3)).Point : ZMod 3) with
        twistZero | twistOne | twistTwo
    · exact (twistNonzero twistZero).elim
    · norm_num [baseOne, twistOne, cardCast] at castPair
      have impossible : (2 : ZMod 3) ≠ 4 := by decide
      exact (impossible castPair).elim
    · norm_num [baseOne, twistTwo, cardCast] at castPair
      have impossible : (3 : ZMod 3) ≠ 4 := by decide
      exact (impossible castPair).elim
  · exact baseTwo

theorem prime_field_rootless_order_mod_three_one
    (p : ℕ) [Fact p.Prime]
    (modOne : p % 3 = 1)
    (a b : ℤ)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0) :
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point : ZMod 3) = 2 := by
  have two : (2 : ZMod p) ≠ 0 :=
    ZMod.prime_ne_zero p 2 (by omega)
  have odd : ringChar (ZMod p) ≠ 2 := by
    exact (ZMod.ringChar_zmod_n p).substr (by omega)
  apply rootless_order_mod_three_of_field_card_one
    (a : ZMod p) (b : ZMod p) two odd nonsingular noRoot
  simpa only [ZMod.card] using modOne

set_option linter.style.haveILetI false in
/-- A rootless three-division polynomial rules out three dividing the
    prime-field curve order in either determinant class. -/
theorem prime_field_rootless_order_mod_three_nonzero
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0) :
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point : ZMod 3) ≠ 0 := by
  have two : (2 : ZMod p) ≠ 0 :=
    ZMod.prime_ne_zero p 2 (by omega)
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
    (a : ZMod p) (b : ZMod p)).IsElliptic := by
      simpa using twist_isElliptic
        (a : ZMod p) (b : ZMod p) 1 two nonsingular one_ne_zero
  intro zero
  have divides : 3 ∣ Nat.card
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point :=
    (ZMod.natCast_eq_zero_iff _ _).mp zero
  obtain ⟨x, root⟩ := three_dvd_curve_order_implies_psi3_root
    (a : ZMod p) (b : ZMod p) two nonsingular divides
  exact noRoot x root

end Cryptopals.SEAThreeTwistBridge
