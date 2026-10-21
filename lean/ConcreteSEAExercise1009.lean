import MathlibCurveOrder
import QuadraticTwistCount

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A paired-curve point-order certificate for the small curve exercised by
both Challenge 59 SEA implementations. The proposed cardinality occurs only
in the theorem and scalar checks; no point enumeration or cached SEA output
is used to establish the group cardinality. -/
namespace Cryptopals.ConcreteSEAExercise1009

open Cryptopals.QuadraticTwistCount
open Cryptopals.CurveOrderBridge

private instance : Fact (Nat.Prime 1009) := ⟨by norm_num⟩

private abbrev Curve := shortCurve (2 : ZMod 1009) 3

theorem elliptic : Curve.IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

def witness : Curve.Point := by
  letI : Curve.IsElliptic := elliptic
  exact .some 10 425
    (Curve.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem witness_period : 1068 • witness = 0 := by
  decide +kernel

theorem witness_nonzero_half : 534 • witness ≠ 0 := by
  decide +kernel

theorem witness_nonzero_third : 356 • witness ≠ 0 := by
  decide +kernel

theorem witness_nonzero_eighty_ninth : 12 • witness ≠ 0 := by
  decide +kernel

theorem witness_exact_order : addOrderOf witness = 1068 := by
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul (by decide)
    witness_period
  intro q prime divides
  have factor : 1068 = 2 * 2 * 3 * 89 := by decide
  rw [factor] at divides
  simp only [Nat.Prime.dvd_mul prime] at divides
  have cases : q = 2 ∨ q = 3 ∨ q = 89 := by
    simpa only [(Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 2) prime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 3) prime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 89) prime.ne_one),
      eq_comm, or_self, or_assoc] using divides
  rcases cases with h2 | h3 | h89
  · subst q
    simpa only [show 1068 / 2 = 534 by decide] using witness_nonzero_half
  · subst q
    simpa only [show 1068 / 3 = 356 by decide] using witness_nonzero_third
  · subst q
    simpa only [show 1068 / 89 = 12 by decide] using
      witness_nonzero_eighty_ninth

private abbrev Twist := shortCurve ((2 : ZMod 1009) * 11 ^ 2)
  ((3 : ZMod 1009) * 11 ^ 3)

theorem twist_elliptic : Twist.IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

def twistWitness : Twist.Point := by
  letI : Twist.IsElliptic := twist_elliptic
  exact .some 27 254
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem twist_period : 952 • twistWitness = 0 := by
  decide +kernel

theorem twist_nonzero_half : 476 • twistWitness ≠ 0 := by
  decide +kernel

theorem twist_nonzero_seventh : 136 • twistWitness ≠ 0 := by
  decide +kernel

theorem twist_nonzero_seventeenth : 56 • twistWitness ≠ 0 := by
  decide +kernel

theorem twist_exact_order : addOrderOf twistWitness = 952 := by
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul (by decide)
    twist_period
  intro q prime divides
  have factor : 952 = 2 * 2 * 2 * 7 * 17 := by decide
  rw [factor] at divides
  simp only [Nat.Prime.dvd_mul prime] at divides
  have cases : q = 2 ∨ q = 7 ∨ q = 17 := by
    simpa only [(Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 2) prime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 7) prime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 17) prime.ne_one),
      eq_comm, or_self, or_assoc] using divides
  rcases cases with h2 | h7 | h17
  · subst q
    simpa only [show 952 / 2 = 476 by decide] using twist_nonzero_half
  · subst q
    simpa only [show 952 / 7 = 136 by decide] using twist_nonzero_seventh
  · subst q
    simpa only [show 952 / 17 = 56 by decide] using
      twist_nonzero_seventeenth

theorem eleven_nonsquare :
    quadraticChar (ZMod 1009) (11 : ZMod 1009) = -1 := by
  decide +kernel

/-- Lagrange and the quadratic-twist pairing force 1068 and 952 exactly:
their certified point orders already sum to `2 * 1009 + 2`. -/
theorem exercise_curve_orders :
    Nat.card Curve.Point = 1068 ∧ Nat.card Twist.Point = 952 := by
  letI : Curve.IsElliptic := elliptic
  letI : Twist.IsElliptic := twist_elliptic
  have paired : Nat.card Curve.Point + Nat.card Twist.Point = 2020 := by
    have odd : ringChar (ZMod 1009) ≠ 2 := by
      rw [ZMod.ringChar_zmod_n]
      decide
    have nonzero : (11 : ZMod 1009) ≠ 0 := by decide
    simpa only [Curve, Twist, ZMod.card] using
      paired_short_curve_card (11 : ZMod 1009) 2 3 odd
        eleven_nonsquare nonzero
  have baseDivides : 1068 ∣ Nat.card Curve.Point := by
    rw [← witness_exact_order]
    exact addOrderOf_dvd_natCard witness
  have twistDivides : 952 ∣ Nat.card Twist.Point := by
    rw [← twist_exact_order]
    exact addOrderOf_dvd_natCard twistWitness
  have basePositive : 0 < Nat.card Curve.Point := by
    rw [shortCurve_card]
    omega
  have twistPositive : 0 < Nat.card Twist.Point := by
    rw [shortCurve_card]
    omega
  obtain ⟨baseMultiple, baseEqual⟩ := baseDivides
  obtain ⟨twistMultiple, twistEqual⟩ := twistDivides
  omega

end Cryptopals.ConcreteSEAExercise1009
