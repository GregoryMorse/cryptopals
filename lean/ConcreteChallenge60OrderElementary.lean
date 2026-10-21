import ConcreteChallenge60TwistCount
import ConcreteChallenge60Base

/-! A base point of prime order r and a twist point of order 107 fix the
    published base and twist cardinalities without an analytic estimate.
    The elementary paired-fiber count bounds the base order by 2q+1. -/
namespace Cryptopals.ConcreteChallenge60OrderElementary

open Cryptopals.ConcreteCurve
open Cryptopals.CurveOrderBridge
open Cryptopals.QuadraticTwistCount
open Cryptopals.ConcreteChallenge60TwistCount

private abbrev Twist := shortCurve ((-95051 : F) * 2 ^ 2)
  ((11279326 : F) * 2 ^ 3)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def twistPoint107 : Twist.Point := by
  letI : Twist.IsElliptic := twist_elliptic
  exact .some 196337773143142968974886283316188029489
    73570526486604185150781897906290111334
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem twistPoint107_period : (107 : Nat) • twistPoint107 = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem twistPoint107_nonzero : twistPoint107 ≠ 0 := by
  decide +kernel

set_option linter.style.haveILetI false in
theorem twistPoint107_exact_order : addOrderOf twistPoint107 = 107 := by
  haveI : Fact (Nat.Prime 107) := ⟨by decide⟩
  exact addOrderOf_eq_prime twistPoint107_period twistPoint107_nonzero

/-- The published base curve order follows from two small point-order
    certificates, the curve/twist fiber pairing, and integer arithmetic. -/
theorem base_order_unconditional :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 := by
  have hbase : 29246302889428143187362802287225875743 ∣
      Nat.card (curve 11279326).Point := by
    simpa [challenge60_base_exact_order, challenge60Order] using
      addOrderOf_dvd_natCard challenge60BasePoint
  have htwist : 107 ∣ Nat.card Twist.Point := by
    simpa [twistPoint107_exact_order] using
      addOrderOf_dvd_natCard twistPoint107
  have hsum := actual_curve_and_twist_order_sum
  change Nat.card (curve 11279326).Point + Nat.card Twist.Point =
    2 * 233970423115425145524320034830162017933 + 2 at hsum
  obtain ⟨k, hk⟩ := hbase
  obtain ⟨m, hm⟩ := htwist
  have k_le : k ≤ 16 := by
    clear hm
    omega
  have residue : (69 * k) % 107 = 17 := by
    have h := congrArg (fun n : Nat => n % 107) hsum
    rw [hk, hm] at h
    simpa [Nat.add_mod, Nat.mul_mod] using h
  have k_eq : k = 8 := by
    interval_cases k <;> (norm_num at residue <;> norm_num)
  subst k
  simpa using hk

/-- The host twist order is consequently an unconditional theorem. -/
theorem twist_order_unconditional : Nat.card Twist.Point =
    233970423115425145549737651362517029924 :=
  actual_twist_order_of_base_order base_order_unconditional

end Cryptopals.ConcreteChallenge60OrderElementary
