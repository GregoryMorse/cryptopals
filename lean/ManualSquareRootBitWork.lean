import ManualIntegerSquareRoot
import SchoofCrtInverseWork

set_option autoImplicit false

/-! Bit work of the handwritten integer Newton loop. Every division, sum,
halving and stopping comparison is charged, including the final iteration.
The existing logarithmic iteration proof is composed with generated operand
bounds; a value-sized iteration allowance is not used. -/
namespace Cryptopals.ManualSquareRootBitWork

open EuclideanWorkBound

def next (value estimate : Nat) : Nat := (estimate + value / estimate) / 2

def roundCost (value estimate : Nat) : Nat :=
  divisionCharge value estimate + divisionCharge estimate (value / estimate) +
    divisionCharge (estimate + value / estimate) 2 +
    divisionCharge (next value estimate) estimate + 12

def cost (value estimate : Nat) : Nat :=
  roundCost value estimate + if _decreased : next value estimate < estimate then
    cost value (next value estimate) else 0
termination_by estimate

def roundBudget (bits : Nat) : Nat := 4 * (2 * (bits + 1) + 1) ^ 2 + 12

theorem generated_operand_bounds (value estimate bits : Nat)
    (hv : value.size ≤ bits) (he : estimate.size ≤ bits) :
    (value / estimate).size ≤ bits ∧ (estimate + value / estimate).size ≤ bits + 1 ∧
      (next value estimate).size ≤ bits + 1 := by
  have quotient := (Nat.size_le_size (Nat.div_le_self value estimate)).trans hv
  have vb := Nat.size_le.mp quotient
  have eb := Nat.size_le.mp he
  have sum : (estimate + value / estimate).size ≤ bits + 1 := by
    apply Nat.size_le.mpr
    rw [pow_succ]
    omega
  exact ⟨quotient, sum, (Nat.size_le_size (Nat.div_le_self _ 2)).trans sum⟩

theorem round_cost_bound (value estimate bits : Nat) (large : 2 ≤ bits)
    (hv : value.size ≤ bits) (he : estimate.size ≤ bits) :
    roundCost value estimate ≤ roundBudget bits := by
  obtain ⟨q, sum, n⟩ := generated_operand_bounds value estimate bits hv he
  have first := SchoofCrtInverseWork.mixed_division_charge
    value estimate (bits + 1) (bits + 1) (by omega) (by omega)
  have second := SchoofCrtInverseWork.mixed_division_charge
    estimate (value / estimate) (bits + 1) (bits + 1) (by omega) (by omega)
  have third := SchoofCrtInverseWork.mixed_division_charge
    (estimate + value / estimate) 2 (bits + 1) (bits + 1) sum (by change 2 ≤ bits + 1; omega)
  have fourth := SchoofCrtInverseWork.mixed_division_charge
    (next value estimate) estimate (bits + 1) (bits + 1) n (by omega)
  unfold roundCost roundBudget
  nlinarith

theorem cost_by_iterations (value estimate bits : Nat) (large : 2 ≤ bits)
    (hv : value.size ≤ bits) (he : estimate.size ≤ bits) :
    cost value estimate ≤ (ManualIntegerSquareRoot.iterate value estimate).2 * roundBudget bits := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      rw [cost, ManualIntegerSquareRoot.iterate]
      split
      next decreased =>
        have lowered := (Nat.size_le_size (Nat.le_of_lt decreased)).trans he
        have later := ih _ decreased lowered
        have here := round_cost_bound value estimate bits large hv he
        change (estimate + value / estimate) / 2 < estimate at decreased
        rw [ite_eq_left decreased]
        change roundCost value estimate + cost value (next value estimate) ≤
          ((ManualIntegerSquareRoot.iterate value (next value estimate)).2 + 1) * roundBudget bits
        nlinarith
      next stopped =>
        change ¬(estimate + value / estimate) / 2 < estimate at stopped
        rw [ite_eq_right stopped]
        change roundCost value estimate + 0 ≤ 1 * roundBudget bits
        simpa only [Nat.add_zero, Nat.one_mul] using round_cost_bound value estimate bits large hv he

theorem logarithm_bits (value bits : Nat) (bounded : value.size ≤ bits) : value.log2 ≤ bits := by
  by_cases zero : value = 0
  · simp only [zero, Nat.log2_zero]; omega
  · exact Nat.le_of_lt ((Nat.log2_lt zero).mpr (Nat.size_le.mp bounded))

theorem iterate_bit_cost (value estimate bits : Nat) (large : 2 ≤ bits)
    (hv : value.size ≤ bits) (he : estimate.size ≤ bits)
    (upper : value < (estimate + 1) * (estimate + 1)) :
    cost value estimate ≤ (bits + 2) * roundBudget bits := by
  have rounds := ManualIntegerSquareRoot.iterate_cost_log value estimate upper
  have logarithm := logarithm_bits (estimate - Nat.sqrt value) bits
    ((Nat.size_le_size (Nat.sub_le estimate _)).trans he)
  exact (cost_by_iterations value estimate bits large hv he).trans
    (Nat.mul_le_mul_right _ (by omega))

/-- The shifted initial estimate used by the normal C# entry. -/
def shiftedStart (value : Nat) : Nat := 2 ^ ((value.size + 1) / 2)

theorem shifted_start_bits (value : Nat) (large : 2 ≤ value.size) :
    (shiftedStart value).size ≤ value.size := by
  simp only [shiftedStart, Nat.size_pow]
  omega

theorem shifted_start_upper (value : Nat) :
    value < (shiftedStart value + 1) * (shiftedStart value + 1) := by
  have exponent : value.size ≤ (value.size + 1) / 2 + (value.size + 1) / 2 := by omega
  have doubled := (Nat.lt_size_self value).trans_le (Nat.pow_le_pow_right (by decide) exponent)
  rw [pow_add] at doubled
  exact doubled.trans_le (Nat.mul_le_mul (Nat.le_succ _) (Nat.le_succ _))

def shifted (value : Nat) : Nat × Nat :=
  if value < 2 then (value, 0) else ManualIntegerSquareRoot.iterate value (shiftedStart value)

theorem shifted_exact (value : Nat) : (shifted value).1 = Nat.sqrt value := by
  by_cases small : value < 2
  · rcases (by omega : value = 0 ∨ value = 1) with rfl | rfl <;> rfl
  · rw [shifted, ite_eq_right small]
    exact ManualIntegerSquareRoot.iterate_exact value _ (shifted_start_upper value)

def entryCost (value estimate : Nat) : Nat :=
  divisionCharge value 2 + 3 + if value < 2 then 0 else cost value estimate

def entryBudget (bits : Nat) : Nat := (bits + 3) ^ 2 + 3 + (bits + 2) * roundBudget bits

theorem manual_entry_cost (value bits : Nat) (large : 2 ≤ bits) (hv : value.size ≤ bits) :
    entryCost value value ≤ entryBudget bits := by
  have guard := SchoofCrtInverseWork.mixed_division_charge value 2 bits 2 hv (by decide)
  simp only [show bits + 2 + 1 = bits + 3 by omega] at guard
  by_cases small : value < 2
  · simp only [entryCost, small, ↓reduceIte, Nat.add_zero, entryBudget]
    omega
  · have core := iterate_bit_cost value value bits large hv hv (by nlinarith)
    simp only [entryCost, small, ↓reduceIte, entryBudget]
    omega

theorem shifted_entry_cost (value bits : Nat) (large : 2 ≤ bits) (hv : value.size ≤ bits) :
    entryCost value (shiftedStart value) ≤ entryBudget bits := by
  have guard := SchoofCrtInverseWork.mixed_division_charge value 2 bits 2 hv (by decide)
  simp only [show bits + 2 + 1 = bits + 3 by omega] at guard
  by_cases small : value < 2
  · simp only [entryCost, small, ↓reduceIte, Nat.add_zero, entryBudget]
    omega
  · have valueBits : 2 ≤ value.size := by
      by_contra narrow
      have within := Nat.size_le.mp (show value.size ≤ 1 by omega)
      norm_num at within
      omega
    have core := iterate_bit_cost value (shiftedStart value) bits large hv
      ((shifted_start_bits value valueBits).trans hv) (shifted_start_upper value)
    simp only [entryCost, small, ↓reduceIte, entryBudget]
    omega

/-- The bit-length scan, addition, halving and construction of the shifted
estimate are paid once. This is outside the Newton iteration itself. -/
def shiftedInitializationCost (value : Nat) : Nat :=
  value.size + divisionCharge value.size 1 + divisionCharge (value.size + 1) 2 +
    (shiftedStart value).size + 9

def shiftedEntryCost (value : Nat) : Nat :=
  entryCost value (shiftedStart value) + if value < 2 then 0 else shiftedInitializationCost value

def shiftedEntryBudget (bits : Nat) : Nat :=
  entryBudget bits + 2 * bits + divisionCharge bits 1 + divisionCharge (bits + 1) 2 + 9

theorem division_charge_monotone (left right upper : Nat) (h : left ≤ upper) :
    divisionCharge left right ≤ divisionCharge upper right := by
  have monotone := Nat.size_le_size h
  unfold divisionCharge
  exact Nat.pow_le_pow_left
    (show left.size + right.size + 1 ≤ upper.size + right.size + 1 by omega) 2

theorem shifted_complete_entry_cost (value bits : Nat) (large : 2 ≤ bits) (hv : value.size ≤ bits) :
    shiftedEntryCost value ≤ shiftedEntryBudget bits := by
  have loopBound := shifted_entry_cost value bits large hv
  by_cases small : value < 2
  · simp only [shiftedEntryCost, small, ↓reduceIte, Nat.add_zero, shiftedEntryBudget]
    omega
  · have valueBits : 2 ≤ value.size := by
      by_contra narrow
      have within := Nat.size_le.mp (show value.size ≤ 1 by omega)
      norm_num at within
      omega
    have start := (shifted_start_bits value valueBits).trans hv
    have first := division_charge_monotone value.size 1 bits hv
    have second := division_charge_monotone (value.size + 1) 2 (bits + 1) (by omega)
    simp only [shiftedEntryCost, small, ↓reduceIte, shiftedInitializationCost, shiftedEntryBudget]
    omega

end Cryptopals.ManualSquareRootBitWork
