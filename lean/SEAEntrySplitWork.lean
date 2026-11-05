import SEAFieldPowerWork
import Rsa39MillerRabinSource

set_option autoImplicit false
set_option Elab.async false

/-! Once-only extraction n-1 = odd * 2^shifts. Both source schedules
divide by two and increase the same counter. The complete fee includes
every parity test, division and counter update before the witness loop. -/
namespace Cryptopals.SEAEntrySplitWork

open SchoofCrtStepWork

structure Report where
  odd : Nat
  shifts : Nat
  work : Nat

def compute (value : Nat) : Report :=
  if zero : value = 0 then ⟨0, 0, 1⟩ else
    if value % 2 = 0 then
      let later := compute (value / 2)
      ⟨later.odd, later.shifts + 1,
        later.work + 2 * charge value 2 + charge later.shifts 1 + 7⟩
    else ⟨value, 0, charge value 2 + 3⟩
termination_by value
decreasing_by omega

theorem zero_exact : compute 0 = ⟨0, 0, 1⟩ := by
  rw [compute]
  rfl

def unitBudget (bits : Nat) : Nat := 3 * (2 * (bits + 2) + 1)^2 + 8
def budget (value : Nat) : Nat := (value.size + 1) * unitBudget value.size

theorem size_le_value (value : Nat) : value.size ≤ value := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      by_cases zero : value = 0
      · subst value; decide
      · have half := ih (value / 2) (by omega)
        have size := SchoofBinaryPowerWork.size_half value zero
        omega

theorem value_erasure (value : Nat) :
    (compute value).odd = (Rsa39MillerRabinSource.splitTwos value).1 ∧
      (compute value).shifts = (Rsa39MillerRabinSource.splitTwos value).2 := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      by_cases zero : value = 0
      · subst value
        rw [compute, Rsa39MillerRabinSource.splitTwos]
        exact ⟨rfl, rfl⟩
      · by_cases even : value % 2 = 0
        · have later := ih (value / 2) (by omega)
          rw [compute, Rsa39MillerRabinSource.splitTwos]
          simp only [zero, dite_false, even, ite_true]
          exact ⟨later.1, congrArg (fun count => count + 1) later.2⟩
        · rw [compute, Rsa39MillerRabinSource.splitTwos]
          simp only [zero, dite_false, even, ite_false]
          constructor <;> trivial

theorem component_bounds (value : Nat) :
    (compute value).odd ≤ value ∧ (compute value).shifts ≤ value.size := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      by_cases zero : value = 0
      · subst value
        rw [zero_exact]
        exact ⟨Nat.le_refl _, Nat.le_refl _⟩
      · by_cases even : value % 2 = 0
        · have later := ih (value / 2) (by omega)
          have size := SchoofBinaryPowerWork.size_half value zero
          rw [compute]
          simp only [zero, dite_false, even, ite_true]
          constructor <;> omega
        · rw [compute]
          simp only [zero, dite_false, even, ite_false]
          exact ⟨Nat.le_refl _, Nat.zero_le _⟩

theorem factor (value : Nat) : value = (compute value).odd * 2^(compute value).shifts := by
  rw [(value_erasure value).1, (value_erasure value).2]
  exact Rsa39MillerRabinSource.splitTwos_factor value

theorem odd_part (value : Nat) (positive : 0 < value) : (compute value).odd % 2 = 1 := by
  rw [(value_erasure value).1]
  exact Rsa39MillerRabinSource.splitTwos_odd value positive

theorem cost_by_shifts (value bits : Nat) (within : value.size ≤ bits) :
    (compute value).work ≤ ((compute value).shifts + 1) * unitBudget bits := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      have row := charge_bound value 2 (bits + 2)
        (by simpa only [Int.natAbs_natCast] using (show value.size ≤ bits + 2 by omega))
        (by change 2 ≤ bits + 2; omega)
      by_cases zero : value = 0
      · subst value
        simp only [zero_exact, Nat.zero_add, Nat.one_mul]
        unfold unitBudget
        omega
      · by_cases even : value % 2 = 0
        · have halfBits := (Nat.size_le_size (Nat.div_le_self value 2)).trans within
          have later := ih (value / 2) (by omega) halfBits
          have count := (component_bounds (value / 2)).2
          have countBits := (size_le_value (compute (value / 2)).shifts).trans (count.trans halfBits)
          have increment := charge_bound (compute (value / 2)).shifts 1 (bits + 2)
            (by simpa only [Int.natAbs_natCast] using (show (compute (value / 2)).shifts.size ≤ bits + 2 by omega))
            (by change 1 ≤ bits + 2; omega)
          rw [compute]
          simp only [zero, dite_false, even, ite_true]
          rw [Nat.add_mul]
          unfold unitBudget at later ⊢
          omega
        · rw [compute]
          simp only [zero, dite_false, even, ite_false]
          unfold unitBudget
          omega

theorem complete_cost (value : Nat) : (compute value).work ≤ budget value := by
  have actual := cost_by_shifts value value.size (Nat.le_refl _)
  have count := (component_bounds value).2
  exact actual.trans (Nat.mul_le_mul_right (unitBudget value.size) (by omega))

end Cryptopals.SEAEntrySplitWork
