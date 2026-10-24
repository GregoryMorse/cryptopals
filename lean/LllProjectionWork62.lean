import LllInitializationOperandBounds62

set_option autoImplicit false

/-! Projection expression trees and their finite-loop cost. The source
uses a previously computed squared norm at each division; this model
charges that cached division and the numerator dot, not a redundant norm
recomputation. New orthogonal-row norms are charged by initialization. -/
namespace Cryptopals.LllProjectionWork62

open LllGramSchmidtUpdates62 LllProjectionLoop62 LllCanonicalArithmetic62
open LllRawPairBounds62 LllScalarWork62 LllDotWork62 LllRationalNormalization62
open scoped BigOperators Matrix

def residualWork (current component scalar : Rat) : Nat :=
  mulCost (canonical scalar) (canonical component) +
    max (subCost (canonical current) (canonical (scalar * component)))
      (pythonSubCost (canonical current) (canonical (scalar * component))) + 1

def residualBudget (a b c : Nat) : Nat := 2 * scalarBudget (c + (a + b) + 1) + 1

def stepWork {n : Nat} (original previous current : Vector n) : Nat :=
  LllDotWork62.work (List.ofFn original) (List.ofFn previous) 0 +
    divCost (canonical (original ⬝ᵥ previous)) (canonical (norm previous)) +
    ∑ i, residualWork (current i) (previous i) (coefficient original previous) + 1

def stepBudget (dimension bits : Nat) : Nat :=
  dimension * LllDotWork62.stepBudget bits + 1 + operationBudget (2 * bits) +
    dimension * residualBudget (2 * bits) bits bits + 1

def work {n : Nat} (original : Vector n) : List (Vector n) → Vector n → Nat
  | [], _ => 1
  | previous :: remaining, current => stepWork original previous current +
      work original remaining (residual current previous (coefficient original previous))

theorem scalar_budget_mono (first second : Nat) (order : first ≤ second) : scalarBudget first ≤ scalarBudget second := by
  exact Nat.mul_le_mul_left 4 (operation_budget_mono first second order)

theorem residual_raw_heights (current component scalar : Rat) (a b c : Nat)
    (scalarBound : Height (canonical scalar) a) (componentBound : Height (canonical component) b)
    (currentBound : Height (canonical current) c) :
    Height (LllRationalPair62.mul (canonical scalar) (canonical component)) (a + b) ∧
      Height (directSub (canonical current) (canonical (scalar * component))) (c + (a + b) + 1) ∧
      Height (canonical (current - scalar * component)) (c + (a + b) + 1) := by
  have product := mul_pair_height scalar component a b scalarBound componentBound
  exact ⟨mul_height _ _ a b scalarBound componentBound,
    sub_height _ _ c (a + b) currentBound product,
    sub_pair_height current (scalar * component) c (a + b) currentBound product⟩

theorem residual_work_bound (current component scalar : Rat) (a b c : Nat)
    (scalarBound : Height (canonical scalar) a) (componentBound : Height (canonical component) b)
    (currentBound : Height (canonical current) c) : residualWork current component scalar ≤ residualBudget a b c := by
  have product := mul_pair_height scalar component a b scalarBound componentBound
  have multiplication := mul_cost_bound _ _ a b scalarBound componentBound
  have direct := sub_cost_bound _ _ c (a + b) currentBound product
  have python := python_sub_cost_bound _ _ c (a + b) (ne_of_gt (denominator_positive _)) currentBound product
  have order := operation_budget_mono (a + b) (c + (a + b) + 1) (by omega)
  have scaled : operationBudget (c + (a + b) + 1) ≤ scalarBudget (c + (a + b) + 1) := by unfold scalarBudget; omega
  unfold residualWork residualBudget
  omega

theorem coefficient_raw_height {n : Nat} (original previous : Vector n) (bits : Nat)
    (dotBound : Height (canonical (original ⬝ᵥ previous)) bits)
    (normBound : Height (canonical (norm previous)) bits) :
    Height (LllRationalPair62.div (canonical (original ⬝ᵥ previous)) (canonical (norm previous))) (2 * bits) := by
  simpa only [two_mul] using div_height _ _ bits bits dotBound normBound

theorem coefficient_pair_height {n : Nat} (original previous : Vector n) (bits : Nat)
    (dotBound : Height (canonical (original ⬝ᵥ previous)) bits)
    (normBound : Height (canonical (norm previous)) bits) (nonzero : norm previous ≠ 0) :
    Height (canonical (coefficient original previous)) (2 * bits) := by
  simpa only [coefficient, two_mul] using div_pair_height _ _ bits bits nonzero dotBound normBound

theorem step_work_bound {n : Nat} (original previous current : Vector n) (bits : Nat)
    (dotWork : LllDotWork62.work (List.ofFn original) (List.ofFn previous) 0 ≤ n * LllDotWork62.stepBudget bits + 1)
    (dotBound : Height (canonical (original ⬝ᵥ previous)) bits)
    (normBound : Height (canonical (norm previous)) bits) (nonzero : norm previous ≠ 0)
    (previousBound : ∀ i, Height (canonical (previous i)) bits)
    (currentBound : ∀ i, Height (canonical (current i)) bits) : stepWork original previous current ≤ stepBudget n bits := by
  have coefficientBound := coefficient_pair_height original previous bits dotBound normBound nonzero
  have division := div_cost_bound _ _ bits bits dotBound normBound
  have residuals : (∑ i, residualWork (current i) (previous i) (coefficient original previous)) ≤
      n * residualBudget (2 * bits) bits bits := by
    calc
      _ ≤ ∑ _i : Fin n, residualBudget (2 * bits) bits bits := by
        apply Finset.sum_le_sum
        intro i _
        exact residual_work_bound _ _ _ _ _ _ coefficientBound (previousBound i) (currentBound i)
      _ = _ := by simp
  have same : bits + bits = 2 * bits := by omega
  rw [same] at division
  unfold stepWork stepBudget
  omega

theorem work_bound {n : Nat} (original : Vector n) (previous : List (Vector n)) (current : Vector n) (bits : Nat)
    (dots : ∀ u ∈ previous, LllDotWork62.work (List.ofFn original) (List.ofFn u) 0 ≤ n * LllDotWork62.stepBudget bits + 1)
    (dotBounds : ∀ u ∈ previous, Height (canonical (original ⬝ᵥ u)) bits)
    (normBounds : ∀ u ∈ previous, Height (canonical (norm u)) bits)
    (nonzero : ∀ u ∈ previous, norm u ≠ 0)
    (previousBounds : ∀ u ∈ previous, ∀ i, Height (canonical (u i)) bits)
    (prefixes : ∀ count ≤ previous.length, ∀ i,
      Height (canonical (projectLoop original (previous.take count) current i)) bits) :
    work original previous current ≤ previous.length * stepBudget n bits + 1 := by
  induction previous generalizing current with
  | nil => simp only [work, List.length_nil, Nat.zero_mul, Nat.zero_add]; exact le_rfl
  | cons u us ih =>
    have currentBound := prefixes 0 (by omega)
    simp only [List.take_zero, projectLoop] at currentBound
    have head := step_work_bound original u current bits (dots u (by simp)) (dotBounds u (by simp))
      (normBounds u (by simp)) (nonzero u (by simp)) (previousBounds u (by simp)) currentBound
    have tail := ih (residual current u (coefficient original u))
      (fun u member => dots u (List.mem_cons_of_mem _ member))
      (fun u member => dotBounds u (List.mem_cons_of_mem _ member))
      (fun u member => normBounds u (List.mem_cons_of_mem _ member))
      (fun u member => nonzero u (List.mem_cons_of_mem _ member))
      (fun u member => previousBounds u (List.mem_cons_of_mem _ member)) (by
        intro count bounded i
        have reached := prefixes (count + 1) (by simp only [List.length_cons]; omega) i
        simpa only [List.take_succ_cons, projectLoop] using reached)
    rw [work, List.length_cons, Nat.add_mul]
    omega

end Cryptopals.LllProjectionWork62
