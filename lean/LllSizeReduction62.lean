import LllReductionState62
import LllNearestInteger62

set_option autoImplicit false

/-! The complete integer row/coefficient size-reduction update. It preserves
the global reconstruction/orthogonality/norm invariant and the integer
lattice. Nearest-integer reduction uses the proved manual rounding rule. -/
namespace Cryptopals.LllSizeReduction62

open LllGramSchmidtUpdates62 LllReductionState62

def reduceMu {m : Nat} (mu : Fin m → Fin m → Rat)
    (row previous : Fin m) (multiple : Rat) : Fin m → Fin m → Rat := fun i j =>
  if i = row then
    if j < previous then mu row j - multiple * mu previous j
    else if j = previous then mu row j - multiple else mu row j
  else mu i j

def reduce {m n : Nat} (state : State m n) (row previous : Fin m) (multiple : Int) : State m n :=
  { state with
    basis := IntegerLatticeRowOperations.reduceRow state.basis row previous multiple
    mu := reduceMu state.mu row previous (multiple : Rat) }

def nearest (value : Rat) : Int :=
  LllNearestInteger62.round ⟨value.num, value.den⟩

def reduceNearest {m n : Nat} (state : State m n) (row previous : Fin m) : State m n :=
  reduce state row previous (nearest (state.mu row previous))

theorem reduced_mu_lower {m : Nat} (mu : Fin m → Fin m → Rat)
    (row previous column : Fin m) (multiple : Rat) (lower : column < previous) :
    reduceMu mu row previous multiple row column = mu row column - multiple * mu previous column := by
  simp only [reduceMu, ite_true, lower]

theorem reduced_mu_pivot {m : Nat} (mu : Fin m → Fin m → Rat)
    (row previous : Fin m) (multiple : Rat) :
    reduceMu mu row previous multiple row previous = mu row previous - multiple := by
  simp [reduceMu]

theorem reduced_mu_later {m : Nat} (mu : Fin m → Fin m → Rat)
    (row previous column : Fin m) (multiple : Rat) (later : previous < column) :
    reduceMu mu row previous multiple row column = mu row column := by
  have notLower : ¬column < previous := not_lt_of_gt later
  have different : column ≠ previous := ne_of_gt later
  simp only [reduceMu, ite_true, notLower, different, ite_false]

theorem reduced_mu_other_row {m : Nat} (mu : Fin m → Fin m → Rat)
    (row previous index column : Fin m) (multiple : Rat) (different : index ≠ row) :
    reduceMu mu row previous multiple index column = mu index column := by
  simp only [reduceMu, different, ite_false]

theorem triangular_reduction {m : Nat} (mu : Fin m → Fin m → Rat)
    (row previous index column : Fin m) (multiple : Rat) (before : previous < row) :
    triangular (reduceMu mu row previous multiple) index column =
      if index = row then triangular mu row column - multiple * triangular mu previous column
      else triangular mu index column := by
  by_cases selected : index = row
  · subst index
    by_cases lower : column < previous
    · have below : column < row := lt_trans lower before
      simp [triangular, reduceMu, lower, below]
    · by_cases pivot : column = previous
      · subst column
        simp [triangular, reduceMu, before]
      · have later : previous < column := by omega
        have oldZero := triangular_above mu previous column later
        rw [oldZero, mul_zero, sub_zero]
        by_cases below : column < row
        · simp [triangular, reduceMu, lower, pivot, below]
        · simp [triangular, below]
  · simp only [triangular, reduced_mu_other_row _ _ _ _ _ multiple selected,
      selected, ite_false]

theorem reduction_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (row previous : Fin m) (multiple : Int) (before : previous < row) :
    Valid (reduce state row previous multiple) := by
  refine ⟨valid.orthogonal, valid.positive, valid.norm_eq, ?_⟩
  intro index
  by_cases selected : index = row
  · subst index
    change rationalize (IntegerLatticeRowOperations.reduceRow state.basis row previous multiple row) =
      combination (triangular (reduceMu state.mu row previous (multiple : Rat)) row) state.orthogonal
    rw [rationalize_reduction, valid.reconstruction row, valid.reconstruction previous]
    have weights : triangular (reduceMu state.mu row previous (multiple : Rat)) row =
        fun column => triangular state.mu row column -
          (multiple : Rat) * triangular state.mu previous column := by
      funext column
      simpa only [ite_true] using
        triangular_reduction state.mu row previous row column (multiple : Rat) before
    rw [weights, combination_sub]
  · change rationalize (IntegerLatticeRowOperations.reduceRow state.basis row previous multiple index) =
      combination (triangular (reduceMu state.mu row previous (multiple : Rat)) index) state.orthogonal
    rw [IntegerLatticeRowOperations.reduce_row_other _ _ _ _ _ selected,
      valid.reconstruction index]
    congr 1
    funext column
    symm
    simpa only [selected, ite_false] using
      triangular_reduction state.mu row previous index column (multiple : Rat) before

theorem reduction_preserves_lattice {m n : Nat} (state : State m n)
    (row previous : Fin m) (multiple : Int) (before : previous < row) :
    IntegerLatticeRowOperations.lattice (reduce state row previous multiple).basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  exact IntegerLatticeRowOperations.reduce_row_preserves_lattice _ _ _ _ (ne_of_gt before)

theorem reduction_preserves_independence {m n : Nat} (state : State m n) (valid : Valid state)
    (row previous : Fin m) (multiple : Int) (before : previous < row) :
    LinearIndependent Rat (fun i => rationalize ((reduce state row previous multiple).basis i)) := by
  exact rational_basis_independent _ (reduction_preserves_valid state valid row previous multiple before)

theorem zero_reduction {m n : Nat} (state : State m n) (row previous : Fin m) :
    reduce state row previous 0 = state := by
  cases state with
  | mk basis orthogonal mu norms =>
    simp only [reduce, Int.cast_zero]
    congr 1
    · funext i j
      simp [IntegerLatticeRowOperations.reduceRow]
    · funext i j
      by_cases selected : i = row
      · subst i
        simp [reduceMu]
      · simp [reduceMu, selected]

theorem nearest_error_half (value : Rat) :
    |value - (nearest value : Rat)| ≤ (1 : Rat) / 2 := by
  have positive : (0 : Int) < value.den := by exact_mod_cast value.den_pos
  have error := LllNearestInteger62.round_error_half
    ⟨value.num, value.den⟩ positive
  simpa only [nearest, LllRationalPair62.value, Int.cast_natCast, Rat.num_div_den] using error

theorem nearest_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (row previous : Fin m) (before : previous < row) : Valid (reduceNearest state row previous) := by
  exact reduction_preserves_valid state valid row previous _ before

theorem nearest_pivot_size {m n : Nat} (state : State m n) (row previous : Fin m) :
    |(reduceNearest state row previous).mu row previous| ≤ (1 : Rat) / 2 := by
  change |reduceMu state.mu row previous (nearest (state.mu row previous) : Rat) row previous| ≤ _
  rw [reduced_mu_pivot]
  exact nearest_error_half (state.mu row previous)

theorem reduction_keeps_geometry {m n : Nat} (state : State m n)
    (row previous : Fin m) (multiple : Int) :
    (reduce state row previous multiple).orthogonal = state.orthogonal ∧
      (reduce state row previous multiple).norms = state.norms := ⟨rfl, rfl⟩

end Cryptopals.LllSizeReduction62
