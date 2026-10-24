import LllRowReplay62
import IntegerLatticeRowOperations

set_option autoImplicit false

/-! The literal nested-array row operations refine integer lattice operations.
Well-formed dimensions and valid indices are preserved before every step. -/
namespace Cryptopals.LllArrayLattice62

abbrev Matrix := Array (Array Int)

def WellFormed (rows columns : Nat) (basis : Matrix) : Prop :=
  basis.size = rows ∧ ∀ row < rows, basis[row]!.size = columns

def vectors (rows columns : Nat) (basis : Matrix) : Fin rows → Fin columns → Int :=
  fun row column => basis[row.val]![column.val]!

theorem well_formed_set (rows columns : Nat) (basis : Matrix) (row : Nat) (replacement : Array Int)
    (shape : WellFormed rows columns basis) (inside : row < rows)
    (width : replacement.size = columns) : WellFormed rows columns (basis.set! row replacement) := by
  refine ⟨(Array.size_set! _ _ _).trans shape.1, ?_⟩
  intro index within
  by_cases selected : index = row
  · subst index
    rw [Array.getElem!_set!_self basis row replacement (by rw [shape.1]; exact inside)]
    exact width
  · rw [Array.getElem!_set!_ne basis row index replacement (fun same => selected same.symm)]
    exact shape.2 index within

theorem vectors_set (rows columns : Nat) (basis : Matrix) (row : Nat) (replacement : Array Int)
    (height : basis.size = rows) (inside : row < rows) :
    vectors rows columns (basis.set! row replacement) =
      Function.update (vectors rows columns basis) (⟨row, inside⟩ : Fin rows)
        (fun column => replacement[column.val]!) := by
  funext index column
  by_cases selected : index = (⟨row, inside⟩ : Fin rows)
  · subst index
    change (basis.set! row replacement)[row]![column.val]! =
      Function.update (vectors rows columns basis) (⟨row, inside⟩ : Fin rows)
        (fun column => replacement[column.val]!) ⟨row, inside⟩ column
    rw [Array.getElem!_set!_self basis row replacement (by rw [height]; exact inside), Function.update_self]
  · have different : row ≠ index.val := by
      intro same
      exact selected (Fin.ext same.symm)
    change (basis.set! row replacement)[index.val]![column.val]! =
      Function.update (vectors rows columns basis) (⟨row, inside⟩ : Fin rows)
        (fun column => replacement[column.val]!) index column
    rw [Array.getElem!_set!_ne basis row index.val replacement different, Function.update_of_ne selected]
    rfl

theorem mapped_row_value (row older : Array Int) (multiple : Int) (column : Nat)
    (inside : column < row.size) :
    (row.mapIdx (fun index value => value - multiple * older[index]!))[column]! =
      row[column]! - multiple * older[column]! := by
  rw [getElem!_pos _ _ (by simpa only [Array.size_mapIdx] using inside), Array.getElem_mapIdx]
  rw [getElem!_pos row column inside]

def typedOperation (rows : Nat) (step : LllRowReplay62.Step)
    (valid : LllRowReplay62.validStep rows step = true) : IntegerLatticeRowOperations.Operation (Fin rows) := by
  cases step with
  | reduce row previous multiple =>
      have indices : previous < row ∧ row < rows ∧ multiple ≠ 0 := of_decide_eq_true valid
      exact .reduce ⟨row, indices.2.1⟩ ⟨previous, lt_trans indices.1 indices.2.1⟩ multiple
  | swap row =>
      have indices : 0 < row ∧ row < rows := of_decide_eq_true valid
      exact .swap ⟨row, indices.2⟩ ⟨row - 1, by omega⟩

theorem typed_operation_valid (rows : Nat) (step : LllRowReplay62.Step)
    (valid : LllRowReplay62.validStep rows step = true) :
    IntegerLatticeRowOperations.Valid (typedOperation rows step valid) := by
  cases step with
  | reduce row previous multiple =>
      have indices : previous < row ∧ row < rows ∧ multiple ≠ 0 := of_decide_eq_true valid
      change (⟨row, indices.2.1⟩ : Fin rows) ≠ ⟨previous, lt_trans indices.1 indices.2.1⟩
      intro same
      have values := congrArg Fin.val same
      change row = previous at values
      omega
  | swap row => trivial

theorem double_update_swap {ι V : Type*} [DecidableEq ι] (basis : ι → V) (left right : ι)
    (distinct : left ≠ right) :
    Function.update (Function.update basis left (basis right)) right (basis left) =
      basis ∘ Equiv.swap left right := by
  funext index
  by_cases isLeft : index = left
  · subst index
    simp [distinct]
  · by_cases isRight : index = right
    · subst index
      simp
    · simp [isLeft, isRight, Equiv.swap_apply_def]

theorem source_step_well_formed (rows columns : Nat) (basis : Matrix) (step : LllRowReplay62.Step)
    (shape : WellFormed rows columns basis) (valid : LllRowReplay62.validStep rows step = true) :
    WellFormed rows columns (LllRowReplay62.applyStep basis step) := by
  cases step with
  | reduce row previous multiple =>
      have indices : previous < row ∧ row < rows ∧ multiple ≠ 0 := of_decide_eq_true valid
      apply well_formed_set rows columns basis row _ shape indices.2.1
      simpa only [Array.size_mapIdx] using shape.2 row indices.2.1
  | swap row =>
      have indices : 0 < row ∧ row < rows := of_decide_eq_true valid
      have before : row - 1 < rows := by omega
      apply well_formed_set rows columns _ (row - 1) _
        (well_formed_set rows columns basis row _ shape indices.2 (shape.2 (row - 1) before))
        before (shape.2 row indices.2)

theorem source_step_vectors (rows columns : Nat) (basis : Matrix) (step : LllRowReplay62.Step)
    (shape : WellFormed rows columns basis) (valid : LllRowReplay62.validStep rows step = true) :
    vectors rows columns (LllRowReplay62.applyStep basis step) =
      IntegerLatticeRowOperations.applyOperation (vectors rows columns basis) (typedOperation rows step valid) := by
  cases step with
  | reduce row previous multiple =>
      have indices : previous < row ∧ row < rows ∧ multiple ≠ 0 := of_decide_eq_true valid
      change vectors rows columns (basis.set! row
        (basis[row]!.mapIdx (fun column value => value - multiple * basis[previous]![column]!))) = _
      rw [vectors_set rows columns basis row _ shape.1 indices.2.1]
      change Function.update (vectors rows columns basis) (⟨row, indices.2.1⟩ : Fin rows) _ =
        IntegerLatticeRowOperations.reduceRow (vectors rows columns basis)
          ⟨row, indices.2.1⟩ ⟨previous, lt_trans indices.1 indices.2.1⟩ multiple
      unfold IntegerLatticeRowOperations.reduceRow
      congr 1
      funext column
      rw [mapped_row_value _ _ multiple column.val (by rw [shape.2 row indices.2.1]; exact column.isLt)]
      simp only [vectors, Pi.sub_apply, Pi.smul_apply, smul_eq_mul]
  | swap row =>
      have indices : 0 < row ∧ row < rows := of_decide_eq_true valid
      have before : row - 1 < rows := by omega
      have distinct : (⟨row, indices.2⟩ : Fin rows) ≠ ⟨row - 1, before⟩ := by
        intro same
        have values := congrArg Fin.val same
        change row = row - 1 at values
        omega
      change vectors rows columns ((basis.set! row basis[row - 1]!).set! (row - 1) basis[row]!) = _
      rw [vectors_set rows columns _ (row - 1) _ ((Array.size_set! _ _ _).trans shape.1) before,
        vectors_set rows columns basis row _ shape.1 indices.2]
      exact double_update_swap (vectors rows columns basis) _ _ distinct

theorem source_step_preserves_lattice (rows columns : Nat) (basis : Matrix) (step : LllRowReplay62.Step)
    (shape : WellFormed rows columns basis) (valid : LllRowReplay62.validStep rows step = true) :
    IntegerLatticeRowOperations.lattice (vectors rows columns (LllRowReplay62.applyStep basis step)) =
      IntegerLatticeRowOperations.lattice (vectors rows columns basis) := by
  rw [source_step_vectors rows columns basis step shape valid]
  exact IntegerLatticeRowOperations.operation_preserves_lattice _ _ (typed_operation_valid rows step valid)

theorem source_replay_well_formed (rows columns : Nat) (basis : Matrix) (steps : List LllRowReplay62.Step)
    (shape : WellFormed rows columns basis) (valid : ∀ step ∈ steps, LllRowReplay62.validStep rows step = true) :
    WellFormed rows columns (LllRowReplay62.replay basis steps) := by
  induction steps generalizing basis with
  | nil => exact shape
  | cons step rest ih =>
      change WellFormed rows columns (LllRowReplay62.replay (LllRowReplay62.applyStep basis step) rest)
      exact ih _ (source_step_well_formed rows columns basis step shape (valid step (by simp)))
        (fun next member => valid next (by simp [member]))

theorem source_replay_preserves_lattice (rows columns : Nat) (basis : Matrix) (steps : List LllRowReplay62.Step)
    (shape : WellFormed rows columns basis) (valid : ∀ step ∈ steps, LllRowReplay62.validStep rows step = true) :
    IntegerLatticeRowOperations.lattice (vectors rows columns (LllRowReplay62.replay basis steps)) =
      IntegerLatticeRowOperations.lattice (vectors rows columns basis) := by
  induction steps generalizing basis with
  | nil => rfl
  | cons step rest ih =>
      change IntegerLatticeRowOperations.lattice
        (vectors rows columns (LllRowReplay62.replay (LllRowReplay62.applyStep basis step) rest)) = _
      rw [ih _ (source_step_well_formed rows columns basis step shape (valid step (by simp)))
        (fun next member => valid next (by simp [member])),
        source_step_preserves_lattice rows columns basis step shape (valid step (by simp))]

end Cryptopals.LllArrayLattice62
