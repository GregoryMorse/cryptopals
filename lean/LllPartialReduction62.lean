import LllWeightGrowth62

set_option autoImplicit false

/-! Source-shaped intermediate states of the descending loop: take exactly
the requested first steps from a remaining count. Thus the bounds cover
every reached intermediate state, rather than only the final reduced row. -/
namespace Cryptopals.LllPartialReduction62

open LllReductionState62 LllSizeReduction62 LllDescendingReduction62
open LllNormIdentities62 LllWeightGrowth62

def takeReductions {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (steps : Nat) : State m n :=
  match steps, count with
  | 0, _ => state
  | _ + 1, 0 => state
  | steps + 1, previous + 1 =>
    let index : Fin m := ⟨previous, by omega⟩
    takeReductions (reduceNearest state row index) row previous (by omega) steps
termination_by structural steps

theorem take_all_eq_prefix {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) :
    takeReductions state row count bound count = reducePrefix state row count bound := by
  induction count generalizing state with
  | zero => rfl
  | succ previous ih =>
    change takeReductions (reduceNearest state row ⟨previous, by omega⟩) row previous (by omega) previous = _
    exact ih _ (by omega)

theorem take_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (row : Fin m) (count : Nat) (bound : count ≤ row.val) (steps : Nat) :
    Valid (takeReductions state row count bound steps) := by
  induction steps generalizing state count with
  | zero => exact valid
  | succ steps ih =>
    cases count with
    | zero => exact valid
    | succ previous =>
      change Valid (takeReductions (reduceNearest state row ⟨previous, by omega⟩) row previous (by omega) steps)
      apply ih
      exact nearest_preserves_valid state valid row _ (by change previous < row.val; omega)

theorem take_keeps_geometry {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (bound : count ≤ row.val) (steps : Nat) :
    (takeReductions state row count bound steps).orthogonal = state.orthogonal ∧
      (takeReductions state row count bound steps).norms = state.norms := by
  induction steps generalizing state count with
  | zero => exact ⟨rfl, rfl⟩
  | succ steps ih =>
    cases count with
    | zero => exact ⟨rfl, rfl⟩
    | succ previous => exact ih (reduceNearest state row ⟨previous, by omega⟩) previous (by omega)

theorem take_other_row {m n : Nat} (state : State m n) (row other : Fin m)
    (different : other ≠ row) (count : Nat) (bound : count ≤ row.val) (steps : Nat) :
    (takeReductions state row count bound steps).basis other = state.basis other ∧
      (takeReductions state row count bound steps).mu other = state.mu other := by
  induction steps generalizing state count with
  | zero => exact ⟨rfl, rfl⟩
  | succ steps ih =>
    cases count with
    | zero => exact ⟨rfl, rfl⟩
    | succ previous =>
      let index : Fin m := ⟨previous, by omega⟩
      change (takeReductions (reduceNearest state row index) row previous (by omega) steps).basis other = _ ∧
        (takeReductions (reduceNearest state row index) row previous (by omega) steps).mu other = _
      obtain ⟨basisEq, muEq⟩ := ih (reduceNearest state row index) previous (by omega)
      refine ⟨basisEq.trans ?_, muEq.trans ?_⟩
      · exact IntegerLatticeRowOperations.reduce_row_other _ _ _ _ _ different
      · funext column
        exact reduced_mu_other_row _ _ _ _ _ _ different

theorem take_keeps_earlier {m n : Nat} (state : State m n) (row : Fin m)
    (earlier : EarlierReduced state row) (count : Nat) (bound : count ≤ row.val) (steps : Nat) :
    EarlierReduced (takeReductions state row count bound steps) row := by
  intro previous before column lower
  rw [(take_other_row state row previous (ne_of_lt before) count bound steps).2]
  exact earlier previous before column lower

theorem take_weight_growth {m n : Nat} (state : State m n) (row : Fin m)
    (count : Nat) (countBound : count ≤ row.val) (steps : Nat)
    (bound : Rat) (oneLe : 1 ≤ bound) (weights : RowWeights state row bound)
    (earlier : EarlierReduced state row) :
    RowWeights (takeReductions state row count countBound steps) row ((2 : Rat) ^ steps * bound) := by
  induction steps generalizing state count bound with
  | zero => simpa only [takeReductions, pow_zero, one_mul] using weights
  | succ steps ih =>
    cases count with
    | zero =>
      intro column
      exact le_trans (weights column) (le_mul_of_one_le_left (by linarith)
        (one_le_pow₀ (by norm_num : (1 : Rat) ≤ 2)))
    | succ previous =>
      let index : Fin m := ⟨previous, by omega⟩
      have before : index < row := by change previous < row.val; omega
      have nextWeights := nearest_weight_growth state row index before bound oneLe weights earlier
      have nextEarlier := nearest_preserves_earlier state row index earlier
      have completed := ih (reduceNearest state row index) previous (by omega) (2 * bound)
        (by linarith) nextWeights nextEarlier
      have equality : (2 : Rat) ^ steps * (2 * bound) = (2 : Rat) ^ (steps + 1) * bound := by
        rw [pow_succ]
        ring
      rw [equality] at completed
      exact completed

theorem take_selected_multiplier {m n : Nat} (state : State m n) (row previous : Fin m)
    (before : previous < row) (count : Nat) (countBound : count ≤ row.val) (steps : Nat)
    (bound : Rat) (oneLe : 1 ≤ bound) (weights : RowWeights state row bound)
    (earlier : EarlierReduced state row) :
    |(nearest ((takeReductions state row count countBound steps).mu row previous) : Rat)| ≤
      (2 : Rat) ^ steps * bound + 1 / 2 := by
  have bounded := take_weight_growth state row count countBound steps bound oneLe weights earlier previous
  rw [triangular_below _ _ _ before] at bounded
  exact le_trans (nearest_abs_bound _) (add_le_add bounded le_rfl)

end Cryptopals.LllPartialReduction62
