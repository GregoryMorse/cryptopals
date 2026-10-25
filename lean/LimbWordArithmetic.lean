import P256CarryLimb
import Mathlib.Data.Nat.Bitwise

set_option autoImplicit false

/-! Mathematical word semantics for the two subtraction/addition routes.
Signed Python masking and unchecked unsigned C# subtraction give the same
64-bit word and borrow; the widened addition gives the same carry. These
are arithmetic identities, not claims about a native compiler or ABI. -/
namespace Cryptopals.LimbWordArithmetic

open Cryptopals.P256CarryLimb

def pythonSub (left right incoming : Nat) : Nat × Nat :=
  let raw : Int := (left : Int) - (right : Int) - (incoming : Int)
  ((raw % (radix : Int)).toNat, if raw < 0 then 1 else 0)

def csharpSub (left right incoming : Nat) : Nat × Nat :=
  ((left + radix - (right + incoming)) % radix,
    if left < right ∨ (incoming = 1 ∧ left = right) then 1 else 0)

def widenedAdd (left right incoming : Nat) : Nat × Nat :=
  let total := left + right + incoming
  (total % radix, if radix ≤ total then 1 else 0)

theorem csharp_borrow (left right incoming : Nat) (bit : incoming ≤ 1) :
    (left < right ∨ (incoming = 1 ∧ left = right)) ↔ left < right + incoming := by omega

theorem csharp_sub_eq (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix) (bit : incoming ≤ 1) :
    csharpSub left right incoming = subStep left right incoming := by
  have cert := subStep_identity left right incoming leftBound rightBound bit
  unfold csharpSub subStep
  simp only [csharp_borrow left right incoming bit]
  split_ifs with borrow
  · congr 1
    apply Nat.mod_eq_of_lt
    omega
  · congr 1
    have subtract : left + radix - (right + incoming) = (left - (right + incoming)) + radix := by omega
    rw [subtract, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]

theorem python_sub_eq (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix) (bit : incoming ≤ 1) :
    pythonSub left right incoming = subStep left right incoming := by
  have cert := subStep_identity left right incoming leftBound rightBound bit
  unfold pythonSub subStep
  unfold radix at *
  norm_num at *
  split_ifs <;> apply Prod.ext <;> dsimp only <;> omega

theorem widened_add_eq (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix) (bit : incoming ≤ 1) :
    widenedAdd left right incoming = addStep left right incoming := by
  have cert := addStep_identity left right incoming leftBound rightBound bit
  unfold widenedAdd addStep at *
  dsimp only at cert ⊢
  apply Prod.ext (by rfl)
  dsimp only
  unfold radix at *
  norm_num at *
  split_ifs <;> omega

theorem unsigned_wrap_sub (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix) (bit : incoming ≤ 1) :
    ((left : Int) - (right : Int) - (incoming : Int)) % (radix : Int) =
      ((csharpSub left right incoming).1 : Int) := by
  rw [csharp_sub_eq left right incoming leftBound rightBound bit]
  have python := python_sub_eq left right incoming leftBound rightBound bit
  have same := congrArg Prod.fst python
  dsimp only [pythonSub] at same
  have nonnegative : 0 ≤ ((left : Int) - (right : Int) - (incoming : Int)) % (radix : Int) :=
    Int.emod_nonneg _ (by decide)
  omega

theorem word_mask (value bits : Nat) : value &&& (2 ^ bits - 1) = value % 2 ^ bits :=
  Nat.and_two_pow_sub_one_eq_mod value bits

theorem shifted_word (value index : Nat) :
    (value >>> (64 * index)) &&& (radix - 1) = (value / radix ^ index) % radix := by
  rw [Nat.shiftRight_eq_div_pow]
  unfold radix
  rw [word_mask]
  congr 2
  rw [← pow_mul]

theorem shifted_join (value index : Nat) : value <<< (64 * index) = value * radix ^ index := by
  rw [Nat.shiftLeft_eq]
  rw [radix, ← pow_mul]

theorem total_fits_widened_word (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix) (bit : incoming ≤ 1) :
    left + right + incoming < 2 ^ 128 := by
  unfold radix at *
  norm_num at *
  omega

end Cryptopals.LimbWordArithmetic
