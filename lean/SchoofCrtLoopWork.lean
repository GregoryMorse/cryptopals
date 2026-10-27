import SchoofCrtStepWork
import SchoofSourceCRT

set_option autoImplicit false

/-! A generated cost-bearing CRT loop over the supplied residue list.
The loop computes its own inverses and charges every rejected prefix.
Accumulated operand bounds are derived by summing actual auxiliary sizes,
without a prime-distribution or successful-inverse hypothesis. -/
namespace Cryptopals.SchoofCrtLoopWork

open SchoofSourceCRT (Residue)

structure Report where
  result : Option (Nat × Nat)
  work : Nat

def guardCost (step : Residue) : Nat :=
  EuclideanWorkBound.divisionCharge step.value step.ell + 3

def run : List Residue → Nat → Nat → Report
  | [], trace, modulus => ⟨some (trace, modulus), 1⟩
  | step :: rest, trace, modulus =>
      if step.value < step.ell then
        let paid := guardCost step + EuclidInverseWork.wrapperCost modulus step.ell
        match SchoofCrtInverseWork.inverse modulus step.ell with
        | none => ⟨none, paid + 1⟩
        | some inverse =>
            let next := (SchoofCrtStepWork.numerator trace modulus step.ell step.value inverse).toNat
            let later := run rest next (modulus * step.ell)
            ⟨later.result, paid + SchoofCrtStepWork.arithmeticCost trace modulus step.ell step.value inverse +
              later.work + 8⟩
      else ⟨none, guardCost step + 1⟩

def budget : List Residue → Nat → Nat
  | [], _ => 1
  | step :: rest, bits =>
      guardCost step + SchoofCrtInverseWork.budget bits step.ell.size +
        SchoofCrtStepWork.budget bits step.ell.size +
        budget rest (bits + step.ell.size) + 8

def sizes (steps : List Residue) : Nat := (steps.map (fun step => step.ell.size)).sum

/-- For range-checked residues the allowance depends only on the actual
modulus list, with the accumulated input bound advanced after each step. -/
def moduliBudget : List Nat → Nat → Nat
  | [], _ => 1
  | ell :: rest, bits =>
      (2 * ell.size + 1) ^ 2 + 3 + SchoofCrtInverseWork.budget bits ell.size +
        SchoofCrtStepWork.budget bits ell.size + moduliBudget rest (bits + ell.size) + 8

def castState (state : Nat × Nat) : Int × Int := (state.1, state.2)

theorem next_canonical (trace modulus ell residue : Nat) (inverse : Int)
    (ht : trace < modulus) (positive : 0 < ell) :
    (SchoofCrtStepWork.numerator trace modulus ell residue inverse).toNat < modulus * ell := by
  have bound := SchoofCrtStepWork.numerator_canonical trace modulus ell residue inverse ht positive
  have same := Int.toNat_of_nonneg bound.1
  exact_mod_cast (show (((SchoofCrtStepWork.numerator trace modulus ell residue inverse).toNat : Nat) : Int) <
      ((modulus * ell : Nat) : Int) by rw [same]; exact bound.2)

theorem run_cost_bound (steps : List Residue) (trace modulus bits : Nat)
    (ht : trace < modulus) (hm : modulus.size ≤ bits) :
    (run steps trace modulus).work ≤ budget steps bits := by
  induction steps generalizing trace modulus bits with
  | nil => exact Nat.le_refl _
  | cons step rest ih =>
      unfold run
      split
      next hr =>
        have positive : 0 < step.ell := by omega
        have invCost := SchoofCrtInverseWork.wrapper_cost_bound modulus step.ell bits step.ell.size
          positive hm (Nat.le_refl _)
        split
        next failed =>
          simp only [budget]
          omega
        next inverse returned =>
          have hi := SchoofCrtInverseWork.returned_canonical modulus step.ell positive inverse returned
          have arithmetic := SchoofCrtStepWork.arithmetic_cost_bound trace modulus step.ell step.value inverse
            ht positive hr hi bits step.ell.size hm (Nat.le_refl _)
          have nextBound := next_canonical trace modulus step.ell step.value inverse ht positive
          have product := SchoofCrtStepWork.product_bits modulus step.ell bits step.ell.size hm (Nat.le_refl _)
          have later := ih _ _ _ nextBound product
          change guardCost step + EuclidInverseWork.wrapperCost modulus step.ell +
            SchoofCrtStepWork.arithmeticCost trace modulus step.ell step.value inverse +
            (run rest _ _).work + 8 ≤ _
          simp only [budget]
          omega
      next rejected =>
        simp only [budget]
        omega

theorem range_checked_budget (steps : List Residue) (bits : Nat)
    (valid : ∀ step ∈ steps, step.value < step.ell) :
    budget steps bits ≤ moduliBudget (steps.map Residue.ell) bits := by
  induction steps generalizing bits with
  | nil => exact Nat.le_refl _
  | cons step rest ih =>
      have bounded := valid step List.mem_cons_self
      have valueBits := Nat.size_le_size (Nat.le_of_lt bounded)
      have guard := SchoofCrtInverseWork.mixed_division_charge step.value step.ell
        step.ell.size step.ell.size valueBits (Nat.le_refl _)
      have tail := ih (bits + step.ell.size)
        (fun item member => valid item (List.mem_cons_of_mem step member))
      simp only [budget, moduliBudget, List.map_cons, guardCost]
      simp only [show step.ell.size + step.ell.size + 1 = 2 * step.ell.size + 1 by omega] at guard
      omega

theorem range_checked_cost (steps : List Residue) (trace modulus bits : Nat)
    (ht : trace < modulus) (hm : modulus.size ≤ bits)
    (valid : ∀ step ∈ steps, step.value < step.ell) :
    (run steps trace modulus).work ≤ moduliBudget (steps.map Residue.ell) bits :=
  (run_cost_bound steps trace modulus bits ht hm).trans (range_checked_budget steps bits valid)

theorem run_canonical (steps : List Residue) (trace modulus : Nat) (ht : trace < modulus)
    (output : Nat × Nat) (returned : (run steps trace modulus).result = some output) :
    output.1 < output.2 := by
  induction steps generalizing trace modulus with
  | nil =>
      have same : (trace, modulus) = output := Option.some.inj returned
      exact same ▸ ht
  | cons step rest ih =>
      unfold run at returned
      split at returned
      next hr =>
        split at returned
        · contradiction
        next inverse found =>
          exact ih _ _ (next_canonical trace modulus step.ell step.value inverse ht (by omega)) returned
      · contradiction

theorem run_modulus (steps : List Residue) (trace modulus : Nat)
    (output : Nat × Nat) (returned : (run steps trace modulus).result = some output) :
    output.2 = modulus * (steps.map Residue.ell).prod := by
  induction steps generalizing trace modulus with
  | nil =>
      have same : (trace, modulus) = output := Option.some.inj returned
      simp only [List.map_nil, List.prod_nil, Nat.mul_one]
      exact (congrArg Prod.snd same).symm
  | cons step rest ih =>
      unfold run at returned
      split at returned
      next hr =>
        split at returned
        · contradiction
        next inverse found =>
          have later := ih _ _ returned
          simp only [List.map_cons, List.prod_cons]
          simpa only [Nat.mul_assoc] using later
      · contradiction

theorem product_size_bound (steps : List Residue) (modulus bits : Nat) (hm : modulus.size ≤ bits) :
    (modulus * (steps.map Residue.ell).prod).size ≤ bits + sizes steps := by
  induction steps generalizing modulus bits with
  | nil => simpa only [List.map_nil, List.prod_nil, Nat.mul_one, sizes, List.sum_nil, Nat.add_zero] using hm
  | cons step rest ih =>
      have localBound := SchoofCrtStepWork.product_bits modulus step.ell bits step.ell.size hm (Nat.le_refl _)
      have later := ih (modulus * step.ell) (bits + step.ell.size) localBound
      simpa only [List.map_cons, List.prod_cons, sizes, List.sum_cons, Nat.mul_assoc, Nat.add_assoc] using later

theorem run_output_bounds (steps : List Residue) (trace modulus bits : Nat)
    (ht : trace < modulus) (hm : modulus.size ≤ bits)
    (output : Nat × Nat) (returned : (run steps trace modulus).result = some output) :
    output.1 < output.2 ∧ output.1.size ≤ bits + sizes steps ∧ output.2.size ≤ bits + sizes steps := by
  have canonical := run_canonical steps trace modulus ht output returned
  have product := run_modulus steps trace modulus output returned
  have bounded := product_size_bound steps modulus bits hm
  rw [← product] at bounded
  exact ⟨canonical, (Nat.size_le_size (Nat.le_of_lt canonical)).trans bounded, bounded⟩

/-- Erasure is the existing computed-inverse CRT program, rather than a
list of externally supplied inverse witnesses. -/
theorem run_eq_source (steps : List Residue) (trace modulus : Nat) (ht : trace < modulus) :
    (run steps trace modulus).result.map castState =
      (SchoofSourceCRT.instructions steps modulus).map
        (fun program => SchoofTraceCRT.accumulate program (trace, modulus)) := by
  induction steps generalizing trace modulus with
  | nil => rfl
  | cons step rest ih =>
      by_cases hr : step.value < step.ell
      · cases found : SchoofCrtInverseWork.inverse modulus step.ell with
        | none =>
            have manual := (SchoofCrtInverseWork.inverse_eq_manual_int modulus step.ell).symm.trans found
            simp [run, hr, found, SchoofSourceCRT.instructions, manual]
        | some inverse =>
            have manual := (SchoofCrtInverseWork.inverse_eq_manual_int modulus step.ell).symm.trans found
            have positive : 0 < step.ell := by omega
            have nextBound := next_canonical trace modulus step.ell step.value inverse ht positive
            have later := ih _ _ nextBound
            have canonical := SchoofCrtStepWork.numerator_canonical trace modulus step.ell step.value inverse ht positive
            have stepEq := SchoofCrtStepWork.step_eq_numerator trace modulus step.ell step.value inverse ht positive
            simp only [run, hr, ↓reduceIte, found]
            rw [later]
            simp only [SchoofSourceCRT.instructions, hr, ↓reduceIte, manual]
            cases tail : SchoofSourceCRT.instructions rest (modulus * step.ell) with
            | none => rfl
            | some program =>
                simp [SchoofTraceCRT.accumulate, stepEq, Int.toNat_of_nonneg canonical.1]
      · simp only [run, hr, ↓reduceIte, Option.map_none, SchoofSourceCRT.instructions]

end Cryptopals.SchoofCrtLoopWork
