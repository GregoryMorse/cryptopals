import PaddingSeekGap48
import PaddingSourceSingleWindowLower47

set_option autoImplicit false
set_option Elab.async false

/-! Lower bounds on the source's sequential quotient-window search. The
general family has the exact byte-width geometry; it is not asserted to
arise in every complete controller run or to be semiprime at every size. -/
namespace Cryptopals.FiniteWindowSearchLower

open Cryptopals.PaddingSeekGap48
open Cryptopals.PaddingSourceSingleWindowLower47
open PaddingSourceSeek

theorem byte_family_fuel_eq (index : Nat) :
    familyFuel (byteScale index) = (2 : Nat) ^ (8 * index + 9) - 2 := by
  have positive : 0 < (256 : Nat) ^ index := pow_pos (by decide) _
  have atLeastTwo : 2 ≤ (256 : Nat) ^ (index + 1) := by
    rw [pow_succ]
    omega
  have first : familyFuel (byteScale index) =
      2 * (256 : Nat) ^ (index + 1) - 2 := by
    simp only [familyFuel, byteScale]
    omega
  have power : (256 : Nat) ^ (index + 1) =
      (2 : Nat) ^ (8 * (index + 1)) := by
    rw [show (256 : Nat) = 2 ^ 8 by decide, pow_mul]
  have exponent : 8 * (index + 1) + 1 = 8 * index + 9 := by omega
  have doublePower : 2 * (256 : Nat) ^ (index + 1) =
      (2 : Nat) ^ (8 * index + 9) := by
    rw [power, ← exponent, pow_succ]
    omega
  omega

theorem byte_family_exponential_seek (index : Nat) :
    let b : Int := ((256 : Nat) ^ (index + 2) : Int)
    let lower := 3 * b - 2
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    (2 : Nat) ^ (8 * index + 9) - 2 ≤
      (seek (lower, upper) modulus b 2 (3 * b).toNat).windows ∧
    256 * b ≤ modulus ∧ modulus < 65536 * b := by
  simpa only [byte_family_fuel_eq] using
    (byte_source_seek_long_empty_prefix index)

theorem byte_family_exponential_search (index : Nat) (oracle : Int → Bool) :
    let b : Int := ((256 : Nat) ^ (index + 2) : Int)
    let lower := 3 * b - 2
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    (2 : Nat) ^ (8 * index + 9) - 2 ≤
      (PaddingSourceSingle.search oracle (lower, upper) modulus b 2 1).windows ∧
    256 * b ≤ modulus ∧ modulus < 65536 * b := by
  have counted := byte_family_exponential_seek index
  dsimp at counted ⊢
  exact ⟨counted.1.trans
      (one_query_windows_ge_seek oracle _ _ _ _), counted.2⟩

theorem concrete_semiprime_source_search (oracle : Int → Bool) :
    (familyModulus (byteScale 2)).toNat = 645737 * 5088217 ∧
    Nat.Prime 645737 ∧ Nat.Prime 5088217 ∧ 645737 ≠ 5088217 ∧
    256 * familyB (byteScale 2) ≤ familyModulus (byteScale 2) ∧
    familyModulus (byteScale 2) < 65536 * familyB (byteScale 2) ∧
    33554430 ≤
      (PaddingSourceSingle.search oracle
        (familyLower (byteScale 2), familyUpper (byteScale 2))
        (familyModulus (byteScale 2)) (familyB (byteScale 2)) 2 1).windows := by
  obtain ⟨factorization, leftPrime, rightPrime, distinct,
      lower, upper, counted⟩ := concrete_semiprime_gap
  exact ⟨factorization, leftPrime, rightPrime, distinct, lower, upper,
    counted.trans (one_query_windows_ge_seek oracle _ _ _ _)⟩

end Cryptopals.FiniteWindowSearchLower
