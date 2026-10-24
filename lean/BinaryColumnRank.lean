import BinaryColumnInvariant

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The computed pivot count is the actual rank. Projecting pivotable
columns commutes with every row operation, so the same result applies when
an affine right-hand-side column is retained but not pivoted. -/
namespace Cryptopals.BinaryColumnRank

open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryColumnController
open Cryptopals.BinaryColumnInvariant

def selectColumns {rows columns selected : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (choice : Fin selected → Fin columns) :
    Fin rows → Fin selected → ZMod 2 := fun row column => matrix row (choice column)

theorem select_operation {rows columns selected : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (choice : Fin selected → Fin columns)
    (operation : RowOperation rows) :
    selectColumns (applyOperation matrix operation) choice =
      applyOperation (selectColumns matrix choice) operation := by
  cases operation with
  | swap left right =>
      funext row column
      by_cases atLeft : row = left
      · simp only [selectColumns, applyOperation, swapRows, atLeft, ite_true]
      · by_cases atRight : row = right
        · subst row
          simp only [selectColumns, applyOperation, swapRows, atLeft, ite_false, ite_true]
        · simp only [selectColumns, applyOperation, swapRows, atLeft, atRight, ite_false]
  | xor target pivot _ =>
      funext row column
      by_cases atTarget : row = target <;>
        simp only [selectColumns, applyOperation, xorRow, atTarget, ite_true, ite_false, Pi.add_apply]

theorem select_operations {rows columns selected : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (choice : Fin selected → Fin columns)
    (operations : List (RowOperation rows)) :
    selectColumns (applyOperations matrix operations) choice =
      applyOperations (selectColumns matrix choice) operations := by
  induction operations generalizing matrix with
  | nil => rfl
  | cons operation rest ih =>
      rw [applyOperations, ih, select_operation]
      rfl

theorem select_self {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2) :
    selectColumns matrix (Fin.castLE (le_refl columns)) = matrix := rfl

def coefficientRows {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (within : pivotable ≤ columns) : Fin rows → Fin pivotable → ZMod 2 :=
  selectColumns state.matrix (Fin.castLE within)

def activeRows {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (within : pivotable ≤ columns) (valid : Prefix state pivotable) :
    Fin state.rank → Fin pivotable → ZMod 2 :=
  fun row => coefficientRows state pivotable within (Fin.castLE valid.rankBound row)

def pivotIndex {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (valid : Prefix state pivotable) : Fin state.rank → Fin pivotable :=
  fun index => ⟨state.pivots[index.val].val,
    valid.below _ (List.getElem_mem index.isLt)⟩

theorem active_pivot_minor {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (within : pivotable ≤ columns) (valid : Prefix state pivotable)
    (row column : Fin state.rank) :
    activeRows state pivotable within valid row (pivotIndex state pivotable valid column) =
      if row = column then 1 else 0 := by
  exact (valid.minor column.val column.isLt (Fin.castLE valid.rankBound row)).trans
    (by simp only [Fin.val_castLE, Fin.ext_iff])

theorem active_rows_surjective {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (within : pivotable ≤ columns) (valid : Prefix state pivotable) :
    Function.Surjective (rowMap (activeRows state pivotable within valid)) := by
  exact rowMap_surjective _ (pivotIndex state pivotable valid)
    (active_pivot_minor state pivotable within valid)

theorem active_kernel_eq {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (within : pivotable ≤ columns) (valid : Prefix state pivotable) :
    LinearMap.ker (rowMap (activeRows state pivotable within valid)) =
      LinearMap.ker (rowMap (coefficientRows state pivotable within)) := by
  ext vector
  change rowMap (activeRows state pivotable within valid) vector = 0 ↔
    rowMap (coefficientRows state pivotable within) vector = 0
  rw [rowMap_zero_iff, rowMap_zero_iff]
  constructor
  · intro zero row
    by_cases selected : row.val < state.rank
    · have same : Fin.castLE valid.rankBound (⟨row.val, selected⟩ : Fin state.rank) = row := Fin.ext rfl
      simpa only [activeRows, same] using zero ⟨row.val, selected⟩
    · have zeroRow : coefficientRows state pivotable within row = 0 := by
        funext column
        exact valid.tail row (by omega) (Fin.castLE within column) column.isLt
      rw [zeroRow]
      simp [dot]
  · intro zero row
    exact zero (Fin.castLE valid.rankBound row)

theorem prefix_rank_exact {rows columns : Nat} (state : State rows columns)
    (pivotable : Nat) (within : pivotable ≤ columns) (valid : Prefix state pivotable) :
    Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (coefficientRows state pivotable within))) = state.rank := by
  have activeRank : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (activeRows state pivotable within valid))) = state.rank := by
    rw [LinearMap.range_eq_top.mpr (active_rows_surjective state pivotable within valid),
      finrank_top, Module.finrank_fin_fun]
  have activeDimensions := (rowMap (activeRows state pivotable within valid)).finrank_range_add_finrank_ker
  have fullDimensions := (rowMap (coefficientRows state pivotable within)).finrank_range_add_finrank_ker
  rw [activeRank, active_kernel_eq, Module.finrank_fin_fun] at activeDimensions
  rw [Module.finrank_fin_fun] at fullDimensions
  omega

theorem reduce_selected_kernel {rows columns selected : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat)
    (choice : Fin selected → Fin columns) :
    LinearMap.ker (rowMap (selectColumns (reduce source pivotable).matrix choice)) =
      LinearMap.ker (rowMap (selectColumns source choice)) := by
  rw [reduce_executes, select_operations]
  exact applyOperations_preserves_kernel _ _

theorem reduce_rank_exact {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) (within : pivotable ≤ columns) :
    Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (selectColumns source (Fin.castLE within)))) =
        (reduce source pivotable).rank := by
  have valid := reduce_prefix source pivotable within
  have resultRank := prefix_rank_exact (reduce source pivotable) pivotable within valid
  have finalDimensions :=
    (rowMap (coefficientRows (reduce source pivotable) pivotable within)).finrank_range_add_finrank_ker
  have sourceDimensions :=
    (rowMap (selectColumns source (Fin.castLE within))).finrank_range_add_finrank_ker
  rw [resultRank, coefficientRows, reduce_selected_kernel, Module.finrank_fin_fun] at finalDimensions
  rw [Module.finrank_fin_fun] at sourceDimensions
  omega

theorem reduce_rank_bounds {rows columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2) (pivotable : Nat) (within : pivotable ≤ columns) :
    (reduce source pivotable).rank ≤ rows ∧ (reduce source pivotable).rank ≤ pivotable := by
  refine ⟨(reduce_prefix source pivotable within).rankBound, ?_⟩
  have dimensions :=
    (rowMap (selectColumns source (Fin.castLE within))).finrank_range_add_finrank_ker
  rw [reduce_rank_exact source pivotable within, Module.finrank_fin_fun] at dimensions
  omega

theorem reduce_full_rank {rows columns : Nat} (source : Fin rows → Fin columns → ZMod 2) :
    Module.finrank (ZMod 2) (LinearMap.range (rowMap source)) = (reduce source columns).rank := by
  exact reduce_rank_exact source columns (Nat.le_refl columns)

theorem reduce_zero_tail {rows columns : Nat} (source : Fin rows → Fin columns → ZMod 2)
    (row : Fin rows) (after : (reduce source columns).rank ≤ row.val) :
    (reduce source columns).matrix row = 0 := by
  funext column
  exact reduce_tail_zero source columns (le_refl columns) row after column column.isLt

theorem reduce_empty_budget {rows columns : Nat} (source : Fin rows → Fin columns → ZMod 2) :
    reduce source 0 = initial source := rfl

end Cryptopals.BinaryColumnRank
