import PolynomialCheckedLinearCandidateBitWork63
import GF128WordSquareModDivisionWork63

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped field, coefficient-XOR, and long-division bit work for one
modular polynomial multiplication on a degree-four modulus. -/
namespace Cryptopals.PolynomialWordModMultiplyBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordSchoolbookWork63
open GF128WordSchoolbookBitWork63 GF128WordDivisionBitWork63
open GF128WordSquareModDivisionWork63 PolynomialWordPower63

abbrev Word := GF128Bit.Word
abbrev BitCap := GF128WordDivisionBitWork63.BitCap

def modMultiplyBitCharge (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (left right : List Word) : Nat :=
  let product := schoolbookWithBitWork left right
  product.bitCharge +
    128 * (schoolbookWithWork left right).coefficientXors +
    (divideWordsWithBitWork product.result modulus nonempty).bitCharge

theorem mod_multiply_bit_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (left right : List Word) :
    (divideWordsWithBitWork
      (schoolbookWithBitWork left right).result modulus nonempty).remainder =
      multiplyMod modulus nonempty left right := by
  rw [schoolbook_bit_result, multiplyMod]
  exact congrArg Prod.snd
    (divide_words_bit_result (schoolbookMultiply left right) modulus nonempty)

def degreeFourModMultiplyCap : Nat :=
  5 * 5 * (770 * 128) + 128 * 25 +
    10 * ((5 + 514) * BitCap)

theorem degree_four_mod_multiply_cap_value :
    degreeFourModMultiplyCap = 513993600 := by
  decide +kernel

theorem mod_multiply_bit_charge_le_degree_four (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (left right : List Word)
    (modulusWidth : modulus.length ≤ 5)
    (leftWidth : left.length ≤ 5) (rightWidth : right.length ≤ 5) :
    modMultiplyBitCharge modulus nonempty left right ≤
      degreeFourModMultiplyCap := by
  have fieldWork := schoolbook_bit_charge_le_lengths left right
  have fieldCap :
      (schoolbookWithBitWork left right).bitCharge ≤
        5 * 5 * (770 * 128) := by
    apply fieldWork.trans
    gcongr
  have xorWork := schoolbook_work_coefficient_xor_le left right
  have pairBound : left.length * right.length ≤ 25 := by
    calc
      left.length * right.length ≤ 5 * 5 :=
        Nat.mul_le_mul leftWidth rightWidth
      _ = 25 := by decide
  have xorCap :
      128 * (schoolbookWithWork left right).coefficientXors ≤
        128 * 25 := by
    exact (Nat.mul_le_mul_left 128 xorWork).trans
      (Nat.mul_le_mul_left 128 pairBound)
  have productWidth : (schoolbookWithBitWork left right).result.length ≤ 10 := by
    rw [schoolbook_bit_result]
    have bound := schoolbook_length_le left right
    omega
  have divisionWork := divide_words_bit_charge_le
    (schoolbookWithBitWork left right).result modulus nonempty
  have divisionCap :
      (divideWordsWithBitWork
        (schoolbookWithBitWork left right).result modulus nonempty).bitCharge ≤
        10 * ((5 + 514) * BitCap) := by
    apply divisionWork.trans
    gcongr
  unfold modMultiplyBitCharge degreeFourModMultiplyCap
  exact Nat.add_le_add (Nat.add_le_add fieldCap xorCap) divisionCap

theorem mod_multiply_result_length_le_degree_four (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (left right : List Word)
    (width : modulus.length ≤ 5) :
    (multiplyMod modulus nonempty left right).length ≤ 5 := by
  rw [multiplyMod, DdfCachedArithmetic63.remainder]
  have short := (divideWords_correct
    (schoolbookMultiply left right) modulus nonempty).2
  have trimBound := GF128WordDivisionSteps63.trim_words_length_le modulus
  omega

def powerLoopBitCharge (modulus : List Word)
    (nonempty : trimWords modulus ≠ [])
    (exponent : Nat) (base result : List Word) : Nat :=
  if _zero : exponent = 0 then 0
  else
    let squared := multiplyMod modulus nonempty base base
    let accumulated :=
      if exponent % 2 = 1 then multiplyMod modulus nonempty result base
      else result
    modMultiplyBitCharge modulus nonempty base base +
      (if exponent % 2 = 1 then
        modMultiplyBitCharge modulus nonempty result base else 0) +
      powerLoopBitCharge modulus nonempty (exponent / 2) squared accumulated
termination_by exponent
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero _zero) (by decide)

theorem power_loop_bit_charge_le_calls (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (exponent : Nat)
    (base result : List Word) (modulusWidth : modulus.length ≤ 5)
    (baseWidth : base.length ≤ 5) (resultWidth : result.length ≤ 5) :
    powerLoopBitCharge modulus nonempty exponent base result ≤
      PolynomialWordPower63.multiplications exponent *
        degreeFourModMultiplyCap := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powerLoopBitCharge, PolynomialWordPower63.multiplications]
      · have smaller : exponent / 2 < exponent :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        have squareWidth := mod_multiply_result_length_le_degree_four
          modulus nonempty base base modulusWidth
        have squareCost := mod_multiply_bit_charge_le_degree_four
          modulus nonempty base base modulusWidth baseWidth baseWidth
        by_cases odd : exponent % 2 = 1
        · have nextWidth := mod_multiply_result_length_le_degree_four
            modulus nonempty result base modulusWidth
          have nextCost := mod_multiply_bit_charge_le_degree_four
            modulus nonempty result base modulusWidth resultWidth baseWidth
          have tail := ih (exponent / 2) smaller
            (multiplyMod modulus nonempty base base)
            (multiplyMod modulus nonempty result base)
            squareWidth nextWidth
          rw [powerLoopBitCharge, PolynomialWordPower63.multiplications]
          simp only [zero, dite_false, odd, ite_true]
          nlinarith
        · have tail := ih (exponent / 2) smaller
            (multiplyMod modulus nonempty base base) result
            squareWidth resultWidth
          rw [powerLoopBitCharge, PolynomialWordPower63.multiplications]
          simp only [zero, dite_false, odd, ite_false, add_zero]
          nlinarith

def powerWordsBitCharge (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (seed : List Word)
    (exponent : Nat) : Nat :=
  (divideWordsWithBitWork seed modulus nonempty).bitCharge +
    (divideWordsWithBitWork [1] modulus nonempty).bitCharge +
    powerLoopBitCharge modulus nonempty exponent
      (DdfCachedArithmetic63.remainder modulus seed nonempty)
      (DdfCachedArithmetic63.remainder modulus [1] nonempty)

def degreeFourPowerCap : Nat :=
  4 * ((5 + 514) * BitCap) +
    1024 * degreeFourModMultiplyCap

theorem degree_four_power_cap_value :
    degreeFourPowerCap = 526534056960 := by
  rw [degreeFourPowerCap, degree_four_mod_multiply_cap_value]
  decide +kernel

theorem cubic_power_bit_charge_le_degree_four (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (degree : Nat)
    (modulusWidth : modulus.length ≤ 5)
    (seedWidth : seed.length ≤ 3) (degreeBound : degree ≤ 4) :
    powerWordsBitCharge modulus nonempty seed
      (EdfCubicIdentity63.componentExponent degree) ≤ degreeFourPowerCap := by
  have trimBound := GF128WordDivisionSteps63.trim_words_length_le modulus
  have baseWidth :
      (DdfCachedArithmetic63.remainder modulus seed nonempty).length ≤ 5 := by
    have short := (divideWords_correct seed modulus nonempty).2
    dsimp only [DdfCachedArithmetic63.remainder]
    omega
  have resultWidth :
      (DdfCachedArithmetic63.remainder modulus [1] nonempty).length ≤ 5 := by
    have short := (divideWords_correct [1] modulus nonempty).2
    dsimp only [DdfCachedArithmetic63.remainder]
    omega
  have seedCharge := divide_words_bit_charge_le seed modulus nonempty
  have oneCharge := divide_words_bit_charge_le [1] modulus nonempty
  have loopCharge := power_loop_bit_charge_le_calls modulus nonempty
    (EdfCubicIdentity63.componentExponent degree)
    (DdfCachedArithmetic63.remainder modulus seed nonempty)
    (DdfCachedArithmetic63.remainder modulus [1] nonempty)
    modulusWidth baseWidth resultWidth
  have multiplicationCount := EdfCubicIdentity63.cubic_multiplications_bound degree
  have multiplicationCap :
      PolynomialWordPower63.multiplications
        (EdfCubicIdentity63.componentExponent degree) ≤ 1024 := by omega
  have loopCap := loopCharge.trans
    (Nat.mul_le_mul_right degreeFourModMultiplyCap multiplicationCap)
  have seedCap :
      (divideWordsWithBitWork seed modulus nonempty).bitCharge ≤
        3 * ((5 + 514) * BitCap) := by
    apply seedCharge.trans
    gcongr
  have oneCap :
      (divideWordsWithBitWork [1] modulus nonempty).bitCharge ≤
        (5 + 514) * BitCap := by
    simpa only [List.length_singleton, one_mul] using
      oneCharge.trans (Nat.mul_le_mul_left 1
        (Nat.mul_le_mul_right BitCap (Nat.add_le_add_right modulusWidth 514)))
  unfold powerWordsBitCharge degreeFourPowerCap
  have joined := Nat.add_le_add (Nat.add_le_add seedCap oneCap) loopCap
  nlinarith

end Cryptopals.PolynomialWordModMultiplyBitWork63
