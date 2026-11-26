import GF128WordGCDBitWork63
import GF128WordMonicBitWork63
import GF128WordMonicGCDWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.GF128WordMonicGCDBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordGCDBitWork63 GF128WordMonicBitWork63
open GF128WordMonicGCDWork63

abbrev Word := GF128Bit.Word
abbrev BitCap := GF128WordDivisionBitWork63.BitCap

structure MonicGCDBitWork where
  result : List Word
  bitCharge : Nat

/-- Charge the executable Euclidean divisions and final monic normalization. -/
def monicGcdWithBitWork (left right : List Word) : MonicGCDBitWork :=
  let gcd := gcdWordsWithDivisionBitWork left right
  let normalized := monicWordsWithBitWork gcd.1
  ⟨normalized.result, gcd.2 + normalized.bitCharge⟩

theorem monic_gcd_bit_result (left right : List Word) :
    (monicGcdWithBitWork left right).result = monicGcdWords left right := by
  simp only [monicGcdWithBitWork, monic_bit_result,
    gcd_words_division_bit_result, monicGcdWords]

theorem gcd_bit_result_length_le (left right : List Word) :
    (gcdWordsWithDivisionBitWork left right).1.length ≤
      max left.length right.length := by
  rw [gcd_words_division_bit_result]
  have lengthBound := gcd_words_result_length_le left right
  rw [GF128WordGCDCellWork63.gcd_words_with_cells_result] at lengthBound
  exact lengthBound

theorem monic_gcd_bit_charge_le (left right : List Word) :
    (monicGcdWithBitWork left right).bitCharge ≤
      right.length *
        (max left.length right.length *
          ((max left.length right.length + 514) * BitCap)) +
      (max left.length right.length + 256) * BitCap := by
  have gcdWork := gcd_words_division_bit_charge_le left right
  have monicWork := monic_bit_charge_le_length
    (gcdWordsWithDivisionBitWork left right).1
  have resultLength := gcd_bit_result_length_le left right
  have monicBound :
      ((gcdWordsWithDivisionBitWork left right).1.length + 256) * BitCap ≤
        (max left.length right.length + 256) * BitCap :=
    Nat.mul_le_mul_right BitCap (Nat.add_le_add_right resultLength 256)
  change (gcdWordsWithDivisionBitWork left right).2 +
    (monicWordsWithBitWork (gcdWordsWithDivisionBitWork left right).1).bitCharge ≤ _
  exact Nat.add_le_add gcdWork (monicWork.trans monicBound)

theorem monic_gcd_bit_charge_le_width (left right : List Word)
    (width : Nat) (leftBound : left.length ≤ width)
    (rightBound : right.length ≤ width) :
    (monicGcdWithBitWork left right).bitCharge ≤
      width * (width * ((width + 514) * BitCap)) +
        (width + 256) * BitCap := by
  have work := monic_gcd_bit_charge_le left right
  have maxBound : max left.length right.length ≤ width :=
    max_le leftBound rightBound
  have inner := Nat.mul_le_mul_right BitCap
    (Nat.add_le_add_right maxBound 514)
  have middle := Nat.mul_le_mul maxBound inner
  have outer := Nat.mul_le_mul rightBound middle
  have monic := Nat.mul_le_mul_right BitCap
    (Nat.add_le_add_right maxBound 256)
  exact work.trans (Nat.add_le_add outer monic)

end Cryptopals.GF128WordMonicGCDBitWork63
