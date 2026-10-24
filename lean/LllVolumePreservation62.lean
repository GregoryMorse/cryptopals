import LllDeterminantQuality62
import LllCompleteReduction62
import LllIntegerPotential62

set_option autoImplicit false

/-! The actual source reductions and swaps preserve the full squared
lattice volume. Prefix Gram determinants may change during a swap, but
the full determinant is invariant through the computed complete loop. -/
namespace Cryptopals.LllVolumePreservation62

open LllReductionState62 LllGramSchmidtUpdates62 LllGramDeterminant62
open LllIntegerPotential62 LllAdjacentSwap62 LllDescendingReduction62 LllIteration62
open LllCompleteReduction62 LllTermination62 LllStateInitialization62
open scoped BigOperators

def volumeSquared {m n : Nat} (state : State m n) : Rat := (gram state.basis m le_rfl).det

theorem volume_norm_product {m n : Nat} (state : State m n) (valid : Valid state) :
    volumeSquared state = ∏ i : Fin m, state.norms i := by
  have self (i : Fin m) : i.castLE (le_refl m) = i := Fin.ext rfl
  simpa only [volumeSquared, self] using determinant_eq_norm_product state valid (le_refl m)

theorem volume_prefix_norm {m n : Nat} (state : State m n) (valid : Valid state) :
    volumeSquared state = prefixNorm state m := by
  rw [volume_norm_product state valid]
  have full : Finset.univ.filter (fun i : Fin m => i.val < m) = Finset.univ :=
    Finset.filter_true_of_mem (fun i _ => i.isLt)
  simp only [prefixNorm, full]

theorem descending_volume {m n : Nat} (state : State m n) (valid : Valid state) (row : Fin m)
    (count : Nat) (bounded : count ≤ row.val) :
    volumeSquared (reducePrefix state row count bounded) = volumeSquared state := by
  rw [volume_norm_product _ (prefix_preserves_valid state valid row count bounded), volume_norm_product state valid,
    (prefix_keeps_geometry state row count bounded).2]

theorem swap_volume {m n : Nat} (state : State m n) (valid : Valid state) (left right : Fin m)
    (adjacent : right.val = left.val + 1) : volumeSquared (swap state left right) = volumeSquared state := by
  rw [volume_prefix_norm _ (swap_preserves_valid state valid left right adjacent), volume_prefix_norm state valid,
    swap_prefix_norm state valid left right adjacent m]
  simp only [ne_of_gt right.isLt, ite_false, mul_one]

theorem iteration_volume {m n : Nat} (state : State m n) (valid : Valid state)
    (index : Nat) (lower : 1 ≤ index) (upper : index < m) :
    volumeSquared (iteration state index lower upper).1 = volumeSquared state := by
  dsimp only [iteration]
  split
  · exact descending_volume state valid ⟨index, upper⟩ index le_rfl
  · rw [swap_volume _ (prefix_preserves_valid state valid _ index le_rfl) _ _ (by simp; omega)]
    exact descending_volume state valid ⟨index, upper⟩ index le_rfl

theorem execution_volume {m n : Nat} {state finalState : State m n} {index steps : Nat}
    (execution : Execution state index finalState steps) : Valid state → volumeSquared finalState = volumeSquared state := by
  induction execution with
  | done => intro _; rfl
  | step state index lower upper finalState steps tail ih =>
    intro valid
    exact (ih (iteration_preserves_valid state valid index lower upper)).trans (iteration_volume state valid index lower upper)

theorem complete_volume {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    volumeSquared (reduceIndependent basis independent).state = ((gram basis m le_rfl).det : Rat) := by
  by_cases nonempty : 1 ≤ m
  · exact execution_volume (nonempty_source_execution basis independent nonempty) (initialized_valid basis independent)
  · simp only [reduceIndependent, dite_eq_right nonempty, volumeSquared, initialState]

end Cryptopals.LllVolumePreservation62
