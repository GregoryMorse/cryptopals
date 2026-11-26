import GF128Power
import GF128BitWork63

set_option autoImplicit false
set_option maxRecDepth 1000

namespace Cryptopals.GF128PowerWork63

open GF128Power GF128BitWork63

abbrev Word := GF128Bit.Word

def halvingSteps (exponent : Nat) : Nat :=
  if zero : exponent = 0 then 0
  else 1 + halvingSteps (exponent / 2)
termination_by exponent
decreasing_by
  exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

structure PowerWork where
  result : Word
  multiplicationCalls : Nat
  bitCharge : Nat

/-- The exact square-and-multiply branch structure of `powerLoop`, with every
    called word multiplication charged by its source-shaped bit-position work. -/
def powerLoopWithWork (exponent : Nat) (base result : Word) : PowerWork :=
  if _zero : exponent = 0 then ⟨result, 0, 0⟩
  else
    let square := multiplyWithWork base base
    if _odd : exponent % 2 = 1 then
      let accumulator := multiplyWithWork result base
      let later := powerLoopWithWork (exponent / 2)
        square.result accumulator.result
      ⟨later.result, later.multiplicationCalls + 2,
        later.bitCharge + bitUnits square + bitUnits accumulator⟩
    else
      let later := powerLoopWithWork (exponent / 2)
        square.result result
      ⟨later.result, later.multiplicationCalls + 1,
        later.bitCharge + bitUnits square⟩
termination_by exponent
decreasing_by
  all_goals exact Nat.div_lt_self (Nat.pos_of_ne_zero _zero) (by decide)

theorem power_loop_work_result (exponent : Nat) (base result : Word) :
    (powerLoopWithWork exponent base result).result =
      powerLoop exponent base result := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powerLoopWithWork, powerLoop]
      · have smaller : exponent / 2 < exponent :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        by_cases odd : exponent % 2 = 1
        · have tail := ih (exponent / 2) smaller
            (multiplyWithWork base base).result
            (multiplyWithWork result base).result
          rw [powerLoopWithWork, powerLoop]
          simp only [zero, dite_false, odd, ite_true, dite_true, multiply_work_result]
          simpa only [multiply_work_result] using tail
        · have tail := ih (exponent / 2) smaller
            (multiplyWithWork base base).result result
          rw [powerLoopWithWork, powerLoop]
          simp only [zero, dite_false, odd, ite_false, multiply_work_result]
          simpa only [multiply_work_result] using tail

theorem power_loop_work_calls_le (exponent : Nat) (base result : Word) :
    (powerLoopWithWork exponent base result).multiplicationCalls ≤
      2 * halvingSteps exponent := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powerLoopWithWork, halvingSteps]
      · have smaller : exponent / 2 < exponent :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        by_cases odd : exponent % 2 = 1
        · have tail := ih (exponent / 2) smaller
            (multiplyWithWork base base).result
            (multiplyWithWork result base).result
          rw [powerLoopWithWork, halvingSteps]
          simp only [zero, dite_false, odd, dite_true]
          omega
        · have tail := ih (exponent / 2) smaller
            (multiplyWithWork base base).result result
          rw [powerLoopWithWork, halvingSteps]
          simp only [zero, dite_false, odd]
          omega

theorem power_loop_bit_charge_le_calls (exponent : Nat)
    (base result : Word) :
    (powerLoopWithWork exponent base result).bitCharge ≤
      (770 * 128) *
        (powerLoopWithWork exponent base result).multiplicationCalls := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simp [powerLoopWithWork]
      · have smaller : exponent / 2 < exponent :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        by_cases odd : exponent % 2 = 1
        · have tail := ih (exponent / 2) smaller
            (multiplyWithWork base base).result
            (multiplyWithWork result base).result
          have square := multiply_work_bit_units_le base base
          have accumulator := multiply_work_bit_units_le result base
          rw [powerLoopWithWork]
          simp only [zero, dite_false, odd, dite_true]
          omega
        · have tail := ih (exponent / 2) smaller
            (multiplyWithWork base base).result result
          have square := multiply_work_bit_units_le base base
          rw [powerLoopWithWork]
          simp only [zero, dite_false, odd]
          omega

def inverseWithWork (value : Word) : PowerWork :=
  powerLoopWithWork (2 ^ 128 - 2) value 1

theorem inverse_work_result (value : Word) :
    (inverseWithWork value).result = inverseWord value := by
  exact power_loop_work_result (2 ^ 128 - 2) value 1

theorem halving_steps_inverse : halvingSteps (2 ^ 128 - 2) = 128 := by
  decide +kernel

theorem inverse_work_calls_le (value : Word) :
    (inverseWithWork value).multiplicationCalls ≤ 256 := by
  have bound := power_loop_work_calls_le (2 ^ 128 - 2) value 1
  rw [halving_steps_inverse] at bound
  exact bound

theorem inverse_work_bit_charge_le (value : Word) :
    (inverseWithWork value).bitCharge ≤ 256 * (770 * 128) := by
  change (powerLoopWithWork (2 ^ 128 - 2) value 1).bitCharge ≤
    256 * (770 * 128)
  have perCall := power_loop_bit_charge_le_calls (2 ^ 128 - 2) value 1
  have count := inverse_work_calls_le value
  change (powerLoopWithWork (2 ^ 128 - 2) value 1).multiplicationCalls ≤ 256 at count
  have scaled := Nat.mul_le_mul_left (770 * 128) count
  exact perCall.trans (by omega)

end Cryptopals.GF128PowerWork63
