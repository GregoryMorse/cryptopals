import ConcreteCurve727
import ConcreteCurve727Checks
import ConcreteChallenge60TwistCount
import MathlibCurveOrder
import PrattOrder

namespace Cryptopals.ConcreteCurve727Elementary
open Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def cofactorPoint : (curve 727).Point := by
  letI : (curve 727).IsElliptic := b727_elliptic
  exact .some 76326898641082179165779888971628361259
    220737365379698439830021534157046659210
    ((curve 727).equation_iff_nonsingular.mp
      (((curve 727).equation_iff 76326898641082179165779888971628361259
        220737365379698439830021534157046659210).mpr (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_period : 25558141905671956 • cofactorPoint = 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_2 :
    12779070952835978 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_7 :
    3651163129381708 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_23 :
    1111223561116172 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_37 :
    690760592045188 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_67 :
    381464804562268 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_607 :
    42105670355308 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_1979 :
    12914675040764 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_nonzero_13327 :
    1917771584428 • cofactorPoint ≠ 0 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem cofactor_exact_order :
    addOrderOf cofactorPoint = 25558141905671956 := by
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul (by decide)
    cofactor_period
  intro q hprime hdiv
  have factor : 25558141905671956 = 2 * 2 * 7 * 23 * 37 * 67 * 607 * 1979 * 13327 := by decide
  rw [factor] at hdiv
  simp only [Nat.Prime.dvd_mul hprime] at hdiv
  have cases : q = 2 ∨ q = 7 ∨ q = 23 ∨ q = 37 ∨ q = 67 ∨ q = 607 ∨ q = 1979 ∨ q = 13327 := by
    simpa only [(Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 2) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 7) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 23) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 37) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 67) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 607) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 1979) hprime.ne_one),
      (Nat.Prime.dvd_iff_eq (by norm_num : Nat.Prime 13327) hprime.ne_one), eq_comm, or_assoc, or_self] using hdiv
  rcases cases with h0 | h1 | h2 | h3 | h4 | h5 | h6 | h7
  · subst q
    simpa only [show 25558141905671956 / 2 = 12779070952835978 by decide] using cofactor_nonzero_2
  · subst q
    simpa only [show 25558141905671956 / 7 = 3651163129381708 by decide] using cofactor_nonzero_7
  · subst q
    simpa only [show 25558141905671956 / 23 = 1111223561116172 by decide] using cofactor_nonzero_23
  · subst q
    simpa only [show 25558141905671956 / 37 = 690760592045188 by decide] using cofactor_nonzero_37
  · subst q
    simpa only [show 25558141905671956 / 67 = 381464804562268 by decide] using cofactor_nonzero_67
  · subst q
    simpa only [show 25558141905671956 / 607 = 42105670355308 by decide] using cofactor_nonzero_607
  · subst q
    simpa only [show 25558141905671956 / 1979 = 12914675040764 by decide] using cofactor_nonzero_1979
  · subst q
    simpa only [show 25558141905671956 / 13327 = 1917771584428 by decide] using cofactor_nonzero_13327

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem twist_elliptic :
    (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((727 : F) * 2 ^ 3)).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

theorem cofactor_coprime : Nat.Coprime 25558141905671956
    9154437907847345370883 := by decide

set_option linter.style.haveILetI false in
theorem card_upper : Nat.card (curve 727).Point ≤
    2 * 233970423115425145524320034830162017933 + 1 := by
  letI : (curve 727).IsElliptic := b727_elliptic
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
      (-95051 : F) (727 : F)).IsElliptic := b727_elliptic
  letI : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((727 : F) * 2 ^ 3)).IsElliptic :=
    twist_elliptic
  have paired := Cryptopals.QuadraticTwistCount.paired_short_curve_card
    (2 : F) (-95051 : F) (727 : F)
    Cryptopals.ConcreteChallenge60TwistCount.field_is_odd
    Cryptopals.ConcreteChallenge60TwistCount.two_is_nonsquare
    (by decide)
  change Nat.card (curve 727).Point +
    Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((727 : F) * 2 ^ 3)).Point =
        2 * Fintype.card F + 2 at paired
  have field_card : Fintype.card F =
      233970423115425145524320034830162017933 := ZMod.card _
  rw [field_card] at paired
  have positive_twist : 0 < Nat.card
    (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : F) * 2 ^ 2) ((727 : F) * 2 ^ 3)).Point := Nat.card_pos
  omega

theorem b727_order_unconditional :
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 := by
  have first_div_order : 663413139201923717 ∣
      addOrderOf point727 :=
    Cryptopals.CurveOrderBridge.prime_component_divides_point_order
      point727 233970423115425145545378039958152057148
      663413139201923717
      PrattOrder.prime_663413139201923717
      (by decide) b727_period b727_first_component_nonzero
  have second_div_order : 13799 ∣ addOrderOf point727 :=
    Cryptopals.CurveOrderBridge.prime_component_divides_point_order
      point727 233970423115425145545378039958152057148
      13799 PrattOrder.prime_13799
      (by decide) b727_period b727_second_component_nonzero
  have first_div_card : 663413139201923717 ∣
      Nat.card (curve 727).Point :=
    dvd_trans first_div_order (addOrderOf_dvd_natCard point727)
  have second_div_card : 13799 ∣ Nat.card (curve 727).Point :=
    dvd_trans second_div_order (addOrderOf_dvd_natCard point727)
  have large_coprime : Nat.Coprime 663413139201923717 13799 := by decide
  have large_div_card : 9154437907847345370883 ∣
      Nat.card (curve 727).Point := by
    have product := large_coprime.mul_dvd_of_dvd_of_dvd
      first_div_card second_div_card
    simpa only [show 663413139201923717 * 13799 =
      9154437907847345370883 by decide] using product
  have small_div_card : 25558141905671956 ∣
      Nat.card (curve 727).Point := by
    simpa [cofactor_exact_order] using
      addOrderOf_dvd_natCard cofactorPoint
  have total_div_card :
      233970423115425145545378039958152057148 ∣
        Nat.card (curve 727).Point := by
    have product := cofactor_coprime.mul_dvd_of_dvd_of_dvd
      small_div_card large_div_card
    simpa only [show 25558141905671956 * 9154437907847345370883 =
      233970423115425145545378039958152057148 by decide] using product
  obtain ⟨k, hk⟩ := total_div_card
  have k_le : k ≤ 1 := by
    have upper := card_upper
    clear first_div_order second_div_order first_div_card second_div_card
      large_coprime large_div_card small_div_card
    omega
  have k_pos : 0 < k := by
    have positive_base : 0 < Nat.card (curve 727).Point := Nat.card_pos
    clear first_div_order second_div_order first_div_card second_div_card
      large_coprime large_div_card small_div_card k_le
    omega
  have k_eq : k = 1 := by
    clear first_div_order second_div_order first_div_card second_div_card
      large_coprime large_div_card small_div_card hk
    omega
  subst k
  simpa using hk

end Cryptopals.ConcreteCurve727Elementary
