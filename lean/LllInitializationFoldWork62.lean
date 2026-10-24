import LllInitializationProjectionWork62

set_option autoImplicit false

/-! Counted complete Gram--Schmidt fold, including every projection and
new squared-norm dot. Prefix stability identifies the states used by the
cost recurrence with the actual source construction. -/
namespace Cryptopals.LllInitializationFoldWork62

open LllGramSchmidtUpdates62 LllGramSchmidtState62 LllStateInitialization62
open LllGramSchmidtConstruction62 LllProjectionLoop62 LllRawPairBounds62
open LllInitializationProjectionWork62 LllInitializationOperandBounds62 LllSourceArithmeticBounds62
open LllReductionState62 (rationalize)

def pushWork {n : Nat} (state : State n) (original : Vector n) : Nat :=
  let projected := projectLoop original state.orthogonal original
  LllProjectionWork62.work original state.orthogonal original +
    LllDotWork62.work (List.ofFn projected) (List.ofFn projected) 0 + 1

def work {n : Nat} : List (Vector n) → State n → Nat
  | [], _ => 1
  | original :: rows, state => pushWork state original + work rows (push state original)

def pushBudget (rows columns bits : Nat) : Nat :=
  rows * LllProjectionWork62.stepBudget columns bits + 1 +
    columns * LllDotWork62.stepBudget bits + 1 + 1

def budget (rows columns bits : Nat) : Nat := rows * pushBudget rows columns bits + 1

theorem work_bound {n : Nat} (rows : List (Vector n)) (state : State n) (bound : Nat)
    (prefixes : ∀ index (bounded : index < rows.length),
      pushWork ((rows.take index).foldl push state) rows[index] ≤ bound) :
    work rows state ≤ rows.length * bound + 1 := by
  induction rows generalizing state with
  | nil => simp only [work, List.length_nil, Nat.zero_mul, Nat.zero_add]; exact le_rfl
  | cons row rows ih =>
    have head := prefixes 0 (by simp)
    simp only [List.take_zero, List.foldl_nil, List.getElem_cons_zero] at head
    have tail := ih (push state row) (by
      intro index bounded
      have reached := prefixes (index + 1) (by simp only [List.length_cons]; omega)
      simpa only [List.take_succ_cons, List.foldl_cons, List.getElem_cons_succ] using reached)
    rw [work, List.length_cons, Nat.add_mul]
    omega

theorem prefix_orthogonal {m n : Nat} (basis : Fin m → Fin n → Int) (count : Nat) :
    (run ((sourceRows basis).take count)).orthogonal = (sourceData basis).orthogonal.take count := by
  rw [run_orthogonal, ← gram_take, sourceData, run_orthogonal]

theorem projected_row {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) :
    projectLoop (rationalize (basis row)) ((sourceData basis).orthogonal.take row.val) (rationalize (basis row)) =
      (sourceData basis).orthogonal[row.val]! := by
  have bounded : row.val < (sourceRows basis).length := by rw [source_length]; exact row.isLt
  have formula := run_row_value (sourceRows basis) row.val bounded
  have rowValue : (sourceRows basis)[row.val] = rationalize (basis row) := by
    have actual := source_row basis row
    simpa only [getElem!_pos, bounded] using actual
  have orthogonalBound : row.val < (sourceData basis).orthogonal.length := by rw [source_orthogonal_length]; exact row.isLt
  have same : gramSchmidt ((sourceRows basis).take row.val) = (sourceData basis).orthogonal.take row.val := by
    rw [← run_orthogonal]
    exact prefix_orthogonal basis row.val
  change (sourceData basis).orthogonal[row.val]'orthogonalBound =
    projectLoop (sourceRows basis)[row.val] (gramSchmidt ((sourceRows basis).take row.val)) (sourceRows basis)[row.val] at formula
  simpa only [getElem!_pos, orthogonalBound, rowValue, same] using formula.symm

theorem source_push_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => LllReductionState62.rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) (row : Fin m) :
    pushWork (run ((sourceRows basis).take row.val)) (LllReductionState62.rationalize (basis row)) ≤
      pushBudget m n (sourceBits m n height) := by
  have projections := initialization_projection_work basis independent height entries (Nat.le_of_lt row.isLt) row
  have squared := initialization_norm_dot_work basis independent height entries row
  dsimp only at squared
  have count := Nat.mul_le_mul_right (LllProjectionWork62.stepBudget n (sourceBits m n height)) (Nat.le_of_lt row.isLt)
  unfold pushWork pushBudget
  rw [prefix_orthogonal, projected_row]
  dsimp only
  omega

theorem initialization_work_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => LllReductionState62.rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height) :
    work (sourceRows basis) (empty n) ≤ budget m n (sourceBits m n height) := by
  have result := work_bound (sourceRows basis) (empty n) (pushBudget m n (sourceBits m n height)) (by
    intro index bounded
    have indexBound : index < m := by simpa only [source_length] using bounded
    have actual := source_push_bound basis independent height entries ⟨index, indexBound⟩
    have rowValue : (sourceRows basis)[index] = LllReductionState62.rationalize (basis ⟨index, indexBound⟩) := by
      have given := source_row basis ⟨index, indexBound⟩
      simpa only [getElem!_pos, bounded] using given
    simpa only [run, rowValue] using actual)
  simpa only [budget, source_length] using result

end Cryptopals.LllInitializationFoldWork62
