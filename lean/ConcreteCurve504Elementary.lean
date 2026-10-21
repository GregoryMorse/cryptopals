import ConcreteCurve504
import ConcreteCurve504Checks
import ConcreteChallenge60TwistCount
import MathlibCurveOrder
import PrattOrder
import Mathlib.GroupTheory.OrderOfElement

namespace Cryptopals.ConcreteCurve504Elementary
open Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def point504Cofactor : (curve 504).Point := by
  letI : (curve 504).IsElliptic := b504_elliptic
  exact .some 1455219386388524815243113973899754433
    141719594160538186219860212452624389981
    ((curve 504).equation_iff_nonsingular.mp
      (((curve 504).equation_iff 1455219386388524815243113973899754433
        141719594160538186219860212452624389981).mpr (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_period :
    19810198762970 • point504Cofactor = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_2 :
    9905099381485 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_5 :
    3962039752594 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_7 :
    2830028394710 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_11 :
    1800927160270 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_61 :
    324757356770 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_12157 :
    1629530210 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_nonzero_34693 :
    571014290 • point504Cofactor ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem point504Cofactor_exact_order :
    addOrderOf point504Cofactor = 19810198762970 := by
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul (by decide)
    point504Cofactor_period
  intro q hprime hdiv
  have factor : 19810198762970 = 2 * 5 * 7 * 11 * 61 * 12157 * 34693 := by decide
  rw [factor] at hdiv
  simp only [Nat.Prime.dvd_mul hprime] at hdiv
  have cases : q = 2 ∨ q = 5 ∨ q = 7 ∨ q = 11 ∨ q = 61 ∨ q = 12157 ∨ q = 34693 := by
    simpa only [(Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 2) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 5) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 7) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 11) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 61) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 12157) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 34693) hprime.ne_one), eq_comm, or_assoc] using hdiv
  rcases cases with h0 | h1 | h2 | h3 | h4 | h5 | h6
  · subst q
    simpa only [show 19810198762970 / 2 = 9905099381485 by decide] using point504Cofactor_nonzero_2
  · subst q
    simpa only [show 19810198762970 / 5 = 3962039752594 by decide] using point504Cofactor_nonzero_5
  · subst q
    simpa only [show 19810198762970 / 7 = 2830028394710 by decide] using point504Cofactor_nonzero_7
  · subst q
    simpa only [show 19810198762970 / 11 = 1800927160270 by decide] using point504Cofactor_nonzero_11
  · subst q
    simpa only [show 19810198762970 / 61 = 324757356770 by decide] using point504Cofactor_nonzero_61
  · subst q
    simpa only [show 19810198762970 / 12157 = 1629530210 by decide] using point504Cofactor_nonzero_12157
  · subst q
    simpa only [show 19810198762970 / 34693 = 571014290 by decide] using point504Cofactor_nonzero_34693

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
/-- The b=504 twist is nonsingular, so the paired-fiber count gives an
    elementary upper bound on the base curve's cardinality. -/
theorem twist504_elliptic :
    (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((504 : F) * 2 ^ 3)).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

theorem cofactor504_coprime : Nat.Coprime 19810198762970
    11810604523200031240395593 := by decide

set_option linter.style.haveILetI false in
theorem b504_card_upper : Nat.card (curve 504).Point ≤
    2 * 233970423115425145524320034830162017933 + 1 := by
  letI : (curve 504).IsElliptic := b504_elliptic
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
      (-95051 : F) (504 : F)).IsElliptic := b504_elliptic
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((504 : F) * 2 ^ 3)).IsElliptic :=
    twist504_elliptic
  have paired := Cryptopals.QuadraticTwistCount.paired_short_curve_card
    (2 : F) (-95051 : F) (504 : F)
    Cryptopals.ConcreteChallenge60TwistCount.field_is_odd
    Cryptopals.ConcreteChallenge60TwistCount.two_is_nonsquare
    (by decide)
  change Nat.card (curve 504).Point +
    Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((504 : F) * 2 ^ 3)).Point =
        2 * Fintype.card F + 2 at paired
  have field_card : Fintype.card F =
      233970423115425145524320034830162017933 := ZMod.card _
  rw [field_card] at paired
  have positive_twist : 0 < Nat.card
    (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((504 : F) * 2 ^ 3)).Point := Nat.card_pos
  omega

theorem b504_order_unconditional :
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 := by
  have large_div_order : 11810604523200031240395593 ∣
      addOrderOf point504 :=
    Cryptopals.CurveOrderBridge.prime_component_divides_point_order
      point504 233970423115425145544350131142039591210
      11810604523200031240395593
      PrattOrder.prime_11810604523200031240395593
      (by decide) b504_period b504_component_nonzero
  have large_div_card : 11810604523200031240395593 ∣
      Nat.card (curve 504).Point :=
    dvd_trans large_div_order (addOrderOf_dvd_natCard point504)
  have small_div_card : 19810198762970 ∣
      Nat.card (curve 504).Point := by
    simpa [point504Cofactor_exact_order] using
      addOrderOf_dvd_natCard point504Cofactor
  have total_div_card :
      233970423115425145544350131142039591210 ∣
        Nat.card (curve 504).Point := by
    have product := cofactor504_coprime.mul_dvd_of_dvd_of_dvd
      small_div_card large_div_card
    simpa only [show 19810198762970 * 11810604523200031240395593 =
      233970423115425145544350131142039591210 by decide] using product
  obtain ⟨k, hk⟩ := total_div_card
  have k_le : k ≤ 1 := by
    have upper := b504_card_upper
    clear large_div_order large_div_card small_div_card
    omega
  have k_pos : 0 < k := by
    have positive_base : 0 < Nat.card (curve 504).Point := Nat.card_pos
    clear large_div_order large_div_card small_div_card k_le
    omega
  have k_eq : k = 1 := by
    clear large_div_order large_div_card small_div_card hk
    omega
  subst k
  simpa using hk

end Cryptopals.ConcreteCurve504Elementary
