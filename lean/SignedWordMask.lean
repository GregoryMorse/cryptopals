import LimbSubtractionCompletion
import Mathlib.Data.Int.Bitwise

set_option autoImplicit false

/-! Python's signed infinite-two's-complement mask is Euclidean word
remainder, including negative subtraction and the lowest (-2^64) word.
This closes the signed mask bridge without assuming a host bitwise law. -/
namespace Cryptopals.SignedWordMask

open Cryptopals.P256CarryLimb
open Cryptopals.LimbWordArithmetic

theorem ldiff_partition (mask value : Nat) : (mask &&& value) + Nat.ldiff mask value = mask := by
  induction mask using Nat.binaryRec generalizing value with
  | zero => simp [Nat.ldiff]
  | bit digit mask ih =>
      induction value using Nat.binaryRec with
      | zero => simp [Nat.ldiff]
      | bit other value _ =>
          rw [Nat.land_bit, Nat.ldiff_bit]
          have smaller := ih value
          cases digit <;> cases other <;> simp [Nat.bit] at * <;> omega

theorem ldiff_mask (value bits : Nat) :
    Nat.ldiff (2 ^ bits - 1) value = 2 ^ bits - 1 - value % 2 ^ bits := by
  have partition := ldiff_partition (2 ^ bits - 1) value
  rw [Nat.and_comm, Nat.and_two_pow_sub_one_eq_mod] at partition
  omega

theorem mask_remainder (value : Int) :
    Int.land value ((radix - 1 : Nat) : Int) = value % (radix : Int) := by
  cases value with
  | ofNat value =>
      change ((value &&& (radix - 1) : Nat) : Int) = (value : Int) % (radix : Int)
      unfold radix
      rw [word_mask value 64]
      exact Int.natCast_emod value radix
  | negSucc value =>
      change ((Nat.ldiff (radix - 1) value : Nat) : Int) = Int.negSucc value % (radix : Int)
      unfold radix
      rw [ldiff_mask value 64]
      have castMod := Int.natCast_emod value radix
      unfold radix at *
      norm_num at *
      omega

def maskedPythonSub (left right incoming : Nat) : Nat × Nat :=
  let raw : Int := (left : Int) - (right : Int) - (incoming : Int)
  ((Int.land raw ((radix - 1 : Nat) : Int)).toNat, if raw < 0 then 1 else 0)

theorem masked_python_remainder (left right incoming : Nat) :
    maskedPythonSub left right incoming = pythonSub left right incoming := by
  unfold maskedPythonSub pythonSub
  dsimp only
  rw [mask_remainder]

theorem masked_python_step (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix) (bit : incoming ≤ 1) :
    maskedPythonSub left right incoming = subStep left right incoming := by
  rw [masked_python_remainder]
  exact python_sub_eq left right incoming leftBound rightBound bit

theorem masked_python_output (a b : Nat) :
    Cryptopals.LimbSubtractionCompletion.run maskedPythonSub
      Cryptopals.LimbSubtractionCompletion.pythonSelector a b = limbOutput a b :=
  Cryptopals.LimbSubtractionCompletion.run_exact maskedPythonSub _ masked_python_step
    Cryptopals.LimbSubtractionCompletion.python_selector_exact a b

end Cryptopals.SignedWordMask
