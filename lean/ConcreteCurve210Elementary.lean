import ConcreteCurve210
import ConcreteCurve210Checks
import ConcreteChallenge60TwistCount
import MathlibCurveOrder
import PrattOrder

namespace Cryptopals.ConcreteCurve210Elementary
open Cryptopals.ConcreteCurve
open Cryptopals.QuadraticTwistCount

private abbrev Twist := shortCurve ((-95051 : F) * 2 ^ 2)
  ((210 : F) * 2 ^ 3)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def cofactorPoint : (curve 210).Point := by
  letI : (curve 210).IsElliptic := b210_elliptic
  exact .some 143865799219899166350255643937304374440
    211735474625042207987888677554929819273
    ((curve 210).equation_iff_nonsingular.mp
      (((curve 210).equation_iff 143865799219899166350255643937304374440
        211735474625042207987888677554929819273).mpr (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_period : 297415181519709 • cofactorPoint = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_3 :
    99138393839903 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_11 :
    27037743774519 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_23 :
    12931094848683 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_31 :
    9594038113539 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_89 :
    3341743612581 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_4999 :
    59494935291 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_28411 :
    10468310919 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_exact_order :
    addOrderOf cofactorPoint = 297415181519709 := by
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul (by decide)
    cofactor_period
  intro q hprime hdiv
  have factor : 297415181519709 = 3 * 11 * 23 * 31 * 89 * 4999 * 28411 := by decide
  rw [factor] at hdiv
  simp only [Nat.Prime.dvd_mul hprime] at hdiv
  have cases : q = 3 ∨ q = 11 ∨ q = 23 ∨ q = 31 ∨ q = 89 ∨ q = 4999 ∨ q = 28411 := by
    simpa only [(Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 3) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 11) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 23) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 31) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 89) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 4999) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 28411) hprime.ne_one), eq_comm, or_assoc] using hdiv
  rcases cases with h0 | h1 | h2 | h3 | h4 | h5 | h6
  · subst q
    simpa only [show 297415181519709 / 3 = 99138393839903 by decide] using cofactor_nonzero_3
  · subst q
    simpa only [show 297415181519709 / 11 = 27037743774519 by decide] using cofactor_nonzero_11
  · subst q
    simpa only [show 297415181519709 / 23 = 12931094848683 by decide] using cofactor_nonzero_23
  · subst q
    simpa only [show 297415181519709 / 31 = 9594038113539 by decide] using cofactor_nonzero_31
  · subst q
    simpa only [show 297415181519709 / 89 = 3341743612581 by decide] using cofactor_nonzero_89
  · subst q
    simpa only [show 297415181519709 / 4999 = 59494935291 by decide] using cofactor_nonzero_4999
  · subst q
    simpa only [show 297415181519709 / 28411 = 10468310919 by decide] using cofactor_nonzero_28411

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem twist_elliptic : Twist.IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def twistPoint647 : Twist.Point := by
  letI : Twist.IsElliptic := twist_elliptic
  exact .some 125019169766715092070318648896738473854
    131358949069309757251151195564615454480
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem twistPoint647_period : (647 : Nat) • twistPoint647 = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem twistPoint647_nonzero : twistPoint647 ≠ 0 := by
  decide +kernel

set_option linter.style.haveILetI false in
theorem twistPoint647_exact_order : addOrderOf twistPoint647 = 647 := by
  haveI : Fact (Nat.Prime 647) := ⟨by norm_num⟩
  exact addOrderOf_eq_prime twistPoint647_period twistPoint647_nonzero

/-- The paired count and two certified subgroup divisors force the exact
    cardinality without a Hasse interval. -/
private theorem order_from_divisors (base twist : Nat)
    (sum : base + twist =
      2 * 233970423115425145524320034830162017933 + 2)
    (base_div : 58492605778856286387706636838117531103 ∣ base)
    (twist_div : 647 ∣ twist) :
    base = 233970423115425145550826547352470124412 := by
  obtain ⟨k, hk⟩ := base_div
  obtain ⟨m, hm⟩ := twist_div
  have k_le : k ≤ 7 := by
    clear hm
    omega
  have residue : (254 * k) % 647 = 369 := by
    have h := congrArg (fun n : Nat => n % 647) sum
    rw [hk, hm] at h
    simpa [Nat.add_mod, Nat.mul_mod] using h
  have k_eq : k = 4 := by
    interval_cases k <;> (norm_num at residue <;> norm_num)
  subst k
  simpa using hk

private theorem large_div_card :
    196669872331248564303467 ∣ Nat.card (curve 210).Point := by
  have h₁ : 39726369581 ∣ addOrderOf point210 :=
    Cryptopals.CurveOrderBridge.prime_component_divides_point_order
      point210 233970423115425145550826547352470124412
      39726369581 PrattOrder.prime_39726369581
      (by decide) b210_period b210_first_component_nonzero
  have h₂ : 109138087 ∣ addOrderOf point210 :=
    Cryptopals.CurveOrderBridge.prime_component_divides_point_order
      point210 233970423115425145550826547352470124412
      109138087 PrattOrder.prime_109138087
      (by decide) b210_period b210_second_component_nonzero
  have h₃ : 45361 ∣ addOrderOf point210 :=
    Cryptopals.CurveOrderBridge.prime_component_divides_point_order
      point210 233970423115425145550826547352470124412
      45361 PrattOrder.prime_45361
      (by decide) b210_period b210_third_component_nonzero
  have c₁₂ : Nat.Coprime 39726369581 109138087 := by decide
  have c₁₂₃ : Nat.Coprime (39726369581 * 109138087) 45361 := by decide
  have h : 39726369581 * 109138087 * 45361 ∣
      addOrderOf point210 :=
    c₁₂₃.mul_dvd_of_dvd_of_dvd
      (c₁₂.mul_dvd_of_dvd_of_dvd h₁ h₂) h₃
  have hcard := dvd_trans h (addOrderOf_dvd_natCard point210)
  simpa only [show 39726369581 * 109138087 * 45361 =
    196669872331248564303467 by decide] using hcard

private theorem base_div_card :
    58492605778856286387706636838117531103 ∣
      Nat.card (curve 210).Point := by
  have small : 297415181519709 ∣ Nat.card (curve 210).Point := by
    simpa [cofactor_exact_order] using
      addOrderOf_dvd_natCard cofactorPoint
  have coprime : Nat.Coprime 297415181519709
      196669872331248564303467 := by decide
  have h := coprime.mul_dvd_of_dvd_of_dvd small large_div_card
  simpa only [show 297415181519709 * 196669872331248564303467 =
    58492605778856286387706636838117531103 by decide] using h

set_option linter.style.haveILetI false in
private theorem paired_card :
    Nat.card (curve 210).Point + Nat.card Twist.Point =
      2 * 233970423115425145524320034830162017933 + 2 := by
  letI : (curve 210).IsElliptic := b210_elliptic
  letI : (shortCurve (-95051 : F) (210 : F)).IsElliptic := b210_elliptic
  letI : Twist.IsElliptic := twist_elliptic
  have sum := paired_short_curve_card (2 : F) (-95051 : F) (210 : F)
    Cryptopals.ConcreteChallenge60TwistCount.field_is_odd
    Cryptopals.ConcreteChallenge60TwistCount.two_is_nonsquare
    (by decide)
  change Nat.card (curve 210).Point + Nat.card Twist.Point =
    2 * Fintype.card F + 2 at sum
  have card : Fintype.card F =
    233970423115425145524320034830162017933 := ZMod.card _
  simpa [card] using sum

/-- A second small twist witness removes the analytic interval premise for
    the published b=210 invalid curve. -/
theorem b210_order_unconditional :
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 := by
  have twist_div : 647 ∣ Nat.card Twist.Point := by
    simpa [twistPoint647_exact_order] using
      addOrderOf_dvd_natCard twistPoint647
  exact order_from_divisors
    (Nat.card (curve 210).Point) (Nat.card Twist.Point)
    paired_card base_div_card twist_div

end Cryptopals.ConcreteCurve210Elementary
