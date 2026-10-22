import Rsa39StrongGroupSource
import Mathlib.RingTheory.ZMod.UnitsCyclic
import Mathlib.Algebra.Group.Prod

/-!
Actual CRT transport of strong-test root fibers, and the exact local
prime-power fiber size. The square level is shared across factors: one
must not multiply independently passing strong-test sets.
-/

namespace Cryptopals.Rsa39StrongCrt

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongRoots
open Cryptopals.Rsa39StrongGroupSource

noncomputable def unitsCRT (first second : Nat) (hCoprime : first.Coprime second) :
    (ZMod (first * second))ˣ ≃* (ZMod first)ˣ × (ZMod second)ˣ :=
  (Units.mapEquiv (ZMod.chineseRemainder hCoprime).toMulEquiv).trans MulEquiv.prodUnits

theorem unitsCRT_neg_one (first second : Nat) (hCoprime : first.Coprime second) :
    unitsCRT first second hCoprime (-1) = (-1, -1) := by
  apply Prod.ext
  · apply Units.ext
    change ((ZMod.chineseRemainder hCoprime) (-1 : ZMod (first * second))).1 = -1
    simp
  · apply Units.ext
    change ((ZMod.chineseRemainder hCoprime) (-1 : ZMod (first * second))).2 = -1
    simp

theorem crt_one_root_count (first second : Nat) [NeZero first] [NeZero second]
    [NeZero (first * second)] (hCoprime : first.Coprime second) (exponent : Nat) :
    (powerRoots exponent (1 : (ZMod (first * second))ˣ)).card =
      (powerRoots exponent (1 : (ZMod first)ˣ)).card *
        (powerRoots exponent (1 : (ZMod second)ˣ)).card := by
  rw [powerRoots_equiv_card (unitsCRT first second hCoprime), map_one]
  exact powerRoots_prod_card exponent 1 1

theorem crt_minus_one_root_count (first second : Nat) [NeZero first] [NeZero second]
    [NeZero (first * second)] (hCoprime : first.Coprime second) (exponent : Nat) :
    (powerRoots exponent (-1 : (ZMod (first * second))ˣ)).card =
      (powerRoots exponent (-1 : (ZMod first)ˣ)).card *
        (powerRoots exponent (-1 : (ZMod second)ˣ)).card := by
  rw [powerRoots_equiv_card (unitsCRT first second hCoprime), unitsCRT_neg_one]
  exact powerRoots_prod_card exponent (-1) (-1)

theorem source_crt_sum (first second : Nat) [NeZero first] [NeZero second]
    [NeZero (first * second)] (hCoprime : first.Coprime second)
    (hModulus : 3 ≤ first * second) (hOdd : (first * second) % 2 = 1) :
    (fullPassingSamples (first * second)).card =
      (powerRoots (splitTwos (first * second - 1)).1 (1 : (ZMod first)ˣ)).card *
        (powerRoots (splitTwos (first * second - 1)).1 (1 : (ZMod second)ˣ)).card +
      ∑ count ∈ Finset.range (splitTwos (first * second - 1)).2,
        (powerRoots ((splitTwos (first * second - 1)).1 * 2^count) (-1 : (ZMod first)ˣ)).card *
          (powerRoots ((splitTwos (first * second - 1)).1 * 2^count) (-1 : (ZMod second)ˣ)).card := by
  rw [source_root_sum (first * second) hModulus hOdd,
    crt_one_root_count first second hCoprime]
  congr 1
  apply Finset.sum_congr rfl
  intro count _
  exact crt_minus_one_root_count first second hCoprime _

theorem primePower_one_root_count (prime exponent power : Nat) [NeZero (prime ^ exponent)]
    (hPrime : prime.Prime) (hOdd : prime ≠ 2) (hPositive : 0 < exponent) :
    (powerRoots power (1 : (ZMod (prime ^ exponent))ˣ)).card =
      (prime ^ (exponent - 1) * (prime - 1)).gcd power := by
  have : IsCyclic (ZMod (prime ^ exponent))ˣ :=
    ZMod.isCyclic_units_of_prime_pow prime hPrime hOdd exponent
  rw [powerRoots_one_card, ZMod.card_units_eq_totient, Nat.totient_prime_pow hPrime hPositive]

theorem primePower_root_count (prime exponent power : Nat) [NeZero (prime ^ exponent)]
    (hPrime : prime.Prime) (hOdd : prime ≠ 2) (hPositive : 0 < exponent)
    (target : (ZMod (prime ^ exponent))ˣ) :
    (powerRoots power target).card =
      if ∃ unit : (ZMod (prime ^ exponent))ˣ, unit ^ power = target then
        (prime ^ (exponent - 1) * (prime - 1)).gcd power else 0 := by
  classical
  by_cases hRoot : ∃ unit : (ZMod (prime ^ exponent))ˣ, unit ^ power = target
  · rw [ite_eq_left hRoot, powerRoots_card_of_root power target hRoot]
    exact primePower_one_root_count prime exponent power hPrime hOdd hPositive
  · rw [ite_eq_right hRoot]
    apply Finset.card_eq_zero.mpr
    apply Finset.eq_empty_iff_forall_notMem.mpr
    intro unit hMember
    exact hRoot ⟨unit, (powerRoots_mem power target unit).mp hMember⟩

end Cryptopals.Rsa39StrongCrt
