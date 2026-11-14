import CurveGeneratorSeedBounds

set_option autoImplicit false
set_option Elab.async false

/-! Uniform prices for the executed series primitives. Binary powering
is bounded by its actual bit-depth and intermediate-height schedule,
including odd updates and the omitted terminal square. -/
namespace Cryptopals.CurveGeneratorSeriesPrices

open SEASeriesReductionWork SEASeriesPowerSchedule
open CurveGeneratorSeedBounds

def reductionPrice (field input : Nat) : Nat := 4*(2*(input+field+2)+1)^2+11

def multiplyPrice (field left right precision : Nat) : Nat :=
  SEASeriesMultiplyWork.rawBudget left right precision+
    precision*(reductionPrice field (SEASeriesMultiplyWork.width left right precision)+2)+5

theorem reduction_bound (context : Context) (field input bound : Nat)
    (modulus : modulusBits context ≤ field) (within : input ≤ bound) :
    SEASeriesReductionWork.budget context input ≤ reductionPrice field bound := by
  cases mode : context.modulus with
  | none => simp only [SEASeriesReductionWork.budget,mode]; unfold reductionPrice; omega
  | some p =>
      simp only [modulusBits,mode,Option.map_some,Option.getD_some] at modulus
      simp only [SEASeriesReductionWork.budget,mode]
      unfold reductionPrice
      gcongr
      omega

theorem raw_multiply_mono (a b p A B P : Nat) (ha : a ≤ A) (hb : b ≤ B) (hp : p ≤ P) :
    SEASeriesMultiplyWork.rawBudget a b p ≤ SEASeriesMultiplyWork.rawBudget A B P := by
  have precisionBits := Nat.size_le_size hp
  unfold SEASeriesMultiplyWork.rawBudget SEASeriesMultiplyWork.width SEASeriesMultiplyWork.controlBudget SEASeriesDotWork.stepBudget
  gcongr

theorem multiply_bound (context : Context) (field a b p A B P : Nat)
    (modulus : modulusBits context ≤ field) (ha : a ≤ A) (hb : b ≤ B) (hp : p ≤ P) :
    SEASeriesMultiplyWork.budget context a b p ≤ multiplyPrice field A B P := by
  have raw := raw_multiply_mono a b p A B P ha hb hp
  have precisionBits := Nat.size_le_size hp
  have width : SEASeriesMultiplyWork.width a b p ≤ SEASeriesMultiplyWork.width A B P := by
    unfold SEASeriesMultiplyWork.width
    omega
  have reduction := reduction_bound context field _ _ modulus width
  have reducedRows := Nat.mul_le_mul hp (Nat.add_le_add_right reduction 2)
  unfold SEASeriesMultiplyWork.budget arrayBudget multiplyPrice
  omega

theorem multiply_price_mono (field a b p A B P : Nat) (ha : a ≤ A) (hb : b ≤ B) (hp : p ≤ P) :
    multiplyPrice field a b p ≤ multiplyPrice field A B P := by
  have raw := raw_multiply_mono a b p A B P ha hb hp
  have precisionBits := Nat.size_le_size hp
  unfold multiplyPrice reductionPrice SEASeriesMultiplyWork.width
  gcongr

def inverseWidth (field input precision : Nat) : Nat := input+inverseCap field precision input+precision.size
def inverseRowPrice (field input precision : Nat) : Nat :=
  precision*SEASeriesDotWork.stepBudget (inverseWidth field input precision)+
    reductionPrice field (inverseWidth field input precision)+inverseWidth field input precision+precision+10
def inversePrice (field input precision : Nat) : Nat :=
  SEASeriesInverseWork.guardBudget input+precision+7+precision*inverseRowPrice field input precision+1

theorem inverse_row_bound (context : Context) (field input precision I P : Nat)
    (modulus : modulusBits context ≤ field) (hi : input ≤ I) (hp : precision ≤ P) :
    SEASeriesInverseStep.budget context input (SEASeriesInverseState.filledBits context precision input) precision+3 ≤
      inverseRowPrice field I P := by
  have filled := inverse_bound context field precision input P I modulus hp hi
  have precisionBits := Nat.size_le_size hp
  have width : SEASeriesInverseStep.width input (SEASeriesInverseState.filledBits context precision input) precision ≤
      inverseWidth field I P := by
    unfold SEASeriesInverseStep.width inverseWidth
    omega
  have reduction := reduction_bound context field _ _ modulus width
  have dot : SEASeriesDotWork.stepBudget (SEASeriesInverseStep.width input (SEASeriesInverseState.filledBits context precision input) precision) ≤
      SEASeriesDotWork.stepBudget (inverseWidth field I P) := by unfold SEASeriesDotWork.stepBudget; gcongr
  have rows := Nat.mul_le_mul hp dot
  unfold SEASeriesInverseStep.budget inverseRowPrice
  omega

theorem inverse_price_bound (context : Context) (field input precision I P : Nat)
    (modulus : modulusBits context ≤ field) (hi : input ≤ I) (hp : precision ≤ P) :
    SEASeriesInverseWork.budget context input precision ≤ inversePrice field I P := by
  have row := inverse_row_bound context field input precision I P modulus hi hp
  have scaled := Nat.mul_le_mul (show precision-1 ≤ P by omega) row
  have guard : SEASeriesInverseWork.guardBudget input ≤ SEASeriesInverseWork.guardBudget I := by
    unfold SEASeriesInverseWork.guardBudget
    gcongr
  unfold SEASeriesInverseWork.budget SEASeriesInverseLoop.budget inversePrice
  omega

def powerControlPrice (exponent : Nat) : Nat := 3*(exponent.size+3)^2+exponent.size+12
def powerRowPrice (field precision height exponent : Nat) : Nat :=
  2*multiplyPrice field height height precision+powerControlPrice exponent+1
def powerPrice (field precision input exponent : Nat) : Nat :=
  precision+7+exponent.size*powerRowPrice field precision (powerCap field precision input exponent) exponent+1

theorem power_control_bound (exponent E : Nat) (within : exponent ≤ E) :
    SEASeriesPowerWork.controlCost exponent ≤ powerControlPrice E := by
  have bits := Nat.size_le_size within
  unfold SEASeriesPowerWork.controlCost EuclideanWorkBound.divisionCharge powerControlPrice
  change 3*(exponent.size+2+1)^2+exponent.size+12 ≤ 3*(E.size+3)^2+E.size+12
  have same : exponent.size+2+1 = exponent.size+3 := by omega
  rw [same]
  gcongr

theorem power_run_bound (context : Context) (field precision P E H exponent bits : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (he : exponent ≤ E)
    (heightBound : height context precision bits exponent.size ≤ H) :
    SEASeriesPowerWork.budget context precision exponent bits ≤ exponent.size*powerRowPrice field P H E+1 := by
  induction exponent using Nat.strong_induction_on generalizing bits with
  | h exponent ih =>
      cases exponent with
      | zero => simp only [SEASeriesPowerWork.budget,Nat.size_zero,Nat.zero_mul,Nat.zero_add,le_refl]
      | succ n =>
          have current := (height_ge context precision bits (n+1).size).trans heightBound
          have multiplied := multiply_bound context field bits bits precision H H P modulus current current hp
          have control := power_control_bound (n+1) E he
          have updated : SEASeriesPowerWork.updateBudget context precision (n+1) bits ≤ multiplyPrice field H H P := by
            unfold SEASeriesPowerWork.updateBudget
            split <;> omega
          have depth := half_size (n+1) (by omega)
          by_cases last : (n+1)/2 = 0
          · rw [SEASeriesPowerWork.budget,ite_eq_left last]
            have positive : 1 ≤ (n+1).size := Nat.size_pos.mpr (by omega)
            have allowance := Nat.mul_le_mul_right (powerRowPrice field P H E) positive
            simp only [Nat.one_mul] at allowance
            unfold powerRowPrice at allowance ⊢
            omega
          · have smaller : (n+1)/2 < n+1 := Nat.div_lt_self (by omega) (by decide)
            have tailHeight : height context precision (nextHeight context precision bits) ((n+1)/2).size ≤ H := by
              rw [height_shift,←depth]
              exact heightBound
            have later := ih ((n+1)/2) smaller (nextHeight context precision bits) (by omega) tailHeight
            rw [SEASeriesPowerWork.budget,ite_eq_right last]
            rw [depth,Nat.add_mul,Nat.one_mul]
            unfold powerRowPrice at later ⊢
            omega

theorem power_entry_bound (context : Context) (field precision input exponent P I E : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hi : input ≤ I) (he : exponent ≤ E) :
    SEASeriesPowerWork.entryBudget context precision exponent input ≤ powerPrice field P I E := by
  have height := power_bound context field precision input exponent P I E modulus hp hi he
  have run := power_run_bound context field precision P E (powerCap field P I E) exponent (seedHeight context input) modulus hp he height
  have scaled := Nat.mul_le_mul_right (powerRowPrice field P (powerCap field P I E) E) (Nat.size_le_size he)
  unfold SEASeriesPowerWork.entryBudget powerPrice
  omega

end Cryptopals.CurveGeneratorSeriesPrices
