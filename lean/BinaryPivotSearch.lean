import BinaryPivotSweep
import Mathlib.Data.List.FinRange

set_option autoImplicit false
set_option maxRecDepth 10000

/-! First-row pivot search and its computed swap/XOR stage. The source scans
rows in increasing index order, starting at the current pivot row. Empty
and exhausted searches are characterized exactly. -/
namespace Cryptopals.BinaryPivotSearch

open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.BinaryRowSpan
open Cryptopals.BinaryPivotSweep

def eligible {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (column : Fin columns) (start : Nat) (row : Fin rows) : Prop :=
  start ≤ row.val ∧ matrix row column = 1

instance {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (column : Fin columns) (start : Nat) : DecidablePred (eligible matrix column start) :=
  fun _ => inferInstanceAs (Decidable (_ ∧ _))

def find {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (column : Fin columns) (start : Nat) : List (Fin rows) → Option (Fin rows)
  | [] => none
  | row :: rest => if eligible matrix column start row then some row
      else find matrix column start rest

theorem find_none_iff {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (items : List (Fin rows)) :
    find matrix column start items = none ↔
      ∀ row ∈ items, ¬eligible matrix column start row := by
  induction items with
  | nil => simp [find]
  | cons row rest ih =>
      by_cases active : eligible matrix column start row
      · rw [find, ite_eq_left active]
        simp only [Option.some_ne_none, List.forall_mem_cons, active, not_true_eq_false,
          false_and]
      · rw [find, ite_eq_right active, ih]
        simp only [List.forall_mem_cons, active, not_false_eq_true, true_and]

theorem find_some_spec {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (items : List (Fin rows)) (found : Fin rows)
    (result : find matrix column start items = some found) :
    found ∈ items ∧ eligible matrix column start found := by
  induction items with
  | nil => simp [find] at result
  | cons row rest ih =>
      by_cases active : eligible matrix column start row
      · rw [find, ite_eq_left active, Option.some.injEq] at result
        subst found
        exact ⟨List.mem_cons_self, active⟩
      · rw [find, ite_eq_right active] at result
        obtain ⟨member, qualifies⟩ := ih result
        exact ⟨List.mem_cons_of_mem row member, qualifies⟩

theorem find_minimum {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (items : List (Fin rows))
    (ordered : items.Pairwise (fun left right => left.val ≤ right.val))
    (found : Fin rows) (result : find matrix column start items = some found)
    (other : Fin rows) (member : other ∈ items)
    (qualifies : eligible matrix column start other) : found.val ≤ other.val := by
  induction items with
  | nil => simp at member
  | cons row rest ih =>
      obtain ⟨before, orderedRest⟩ := List.pairwise_cons.mp ordered
      by_cases active : eligible matrix column start row
      · rw [find, ite_eq_left active, Option.some.injEq] at result
        subst found
        rcases List.mem_cons.mp member with same | tail
        · subst other
          exact le_rfl
        · exact before other tail
      · rw [find, ite_eq_right active] at result
        rcases List.mem_cons.mp member with same | tail
        · subst other
          exact (active qualifies).elim
        · exact ih orderedRest result tail

theorem index_ordered (rows : Nat) :
    (List.finRange rows).Pairwise (fun left right => left.val ≤ right.val) := by
  rw [List.pairwise_iff_getElem]
  intro left right leftBound rightBound before
  simpa only [List.getElem_finRange, Fin.val_cast, Fin.val_mk] using Nat.le_of_lt before

def first {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (column : Fin columns) (start : Nat) : Option (Fin rows) :=
  find matrix column start (List.finRange rows)

theorem first_none_iff {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns) (start : Nat) :
    first matrix column start = none ↔
      ∀ row : Fin rows, start ≤ row.val → matrix row column = 0 := by
  rw [first, find_none_iff]
  constructor
  · intro absent row after
    apply binary_ne_one_zero
    intro one
    exact absent row (List.mem_finRange row) ⟨after, one⟩
  · intro zero row _ active
    exact zero_ne_one ((zero row active.1).symm.trans active.2)

theorem first_some_spec {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (found : Fin rows) (result : first matrix column start = some found) :
    start ≤ found.val ∧ matrix found column = 1 ∧
      ∀ other : Fin rows, start ≤ other.val → matrix other column = 1 →
        found.val ≤ other.val := by
  have active := (find_some_spec matrix column start _ found result).2
  refine ⟨active.1, active.2, ?_⟩
  intro other after one
  exact find_minimum matrix column start _ (index_ordered rows) found result
    other (List.mem_finRange other) ⟨after, one⟩

theorem first_exhausted {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (exhausted : rows ≤ start) : first matrix column start = none := by
  apply (first_none_iff matrix column start).mpr
  intro row after
  omega

theorem first_some_iff_minimum {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (found : Fin rows) :
    first matrix column start = some found ↔
      start ≤ found.val ∧ matrix found column = 1 ∧
        ∀ other : Fin rows, start ≤ other.val → matrix other column = 1 →
          found.val ≤ other.val := by
  constructor
  · exact first_some_spec matrix column start found
  · rintro ⟨after, one, minimal⟩
    cases result : first matrix column start with
    | none =>
        have zero := (first_none_iff matrix column start).mp result found after
        exact (zero_ne_one (zero.symm.trans one)).elim
    | some selected =>
        obtain ⟨selectedAfter, selectedOne, selectedMin⟩ :=
          first_some_spec matrix column start selected result
        have lower := minimal selected selectedAfter selectedOne
        have upper := selectedMin found after one
        have same : selected = found := Fin.ext (by omega)
        rw [same]

def counted {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (column : Fin columns) (start : Nat) : List (Fin rows) → Option (Fin rows) × Nat
  | [] => (none, 0)
  | row :: rest =>
      if start ≤ row.val then
        if matrix row column = 1 then (some row, 1)
        else let tail := counted matrix column start rest
             (tail.1, tail.2 + 1)
      else counted matrix column start rest

theorem counted_refines {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (items : List (Fin rows)) :
    (counted matrix column start items).1 = find matrix column start items := by
  induction items with
  | nil => rfl
  | cons row rest ih =>
      by_cases after : start ≤ row.val
      · by_cases one : matrix row column = 1
        · simp only [counted, after, ite_true, one, find, eligible, and_self]
        · simp only [counted, after, ite_true, one, ite_false, find, eligible,
            and_false, ih]
      · simp only [counted, after, ite_false, find, eligible, false_and, ih]

theorem counted_work_bound {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (column : Fin columns)
    (start : Nat) (items : List (Fin rows)) :
    (counted matrix column start items).2 ≤ items.length := by
  induction items with
  | nil => simp [counted]
  | cons row rest ih =>
      by_cases after : start ≤ row.val
      · by_cases one : matrix row column = 1
        · simp only [counted, after, ite_true, one, List.length_cons]
          omega
        · simp only [counted, after, ite_true, one, ite_false, List.length_cons]
          omega
      · simp only [counted, after, ite_false, List.length_cons]
        omega

def stage {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) : Fin rows → Fin columns → ZMod 2 :=
  match first matrix column pivot.val with
  | none => matrix
  | some selected => allRows (swapRows matrix pivot selected) pivot column

def stageTrace {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) : List (RowOperation rows) :=
  match first matrix column pivot.val with
  | none => []
  | some selected => .swap pivot selected ::
      trace (swapRows matrix pivot selected) pivot column (List.finRange rows)

theorem stage_trace_exec {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows) (column : Fin columns) :
    applyOperations matrix (stageTrace matrix pivot column) = stage matrix pivot column := by
  cases result : first matrix column pivot.val with
  | none => simp only [stageTrace, result, applyOperations, stage]
  | some selected =>
      simp only [stageTrace, result, applyOperations, applyOperation, stage,
        allRows, computed_trace_exec]

theorem stage_pivot_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows) (column : Fin columns)
    (selected : Fin rows) (result : first matrix column pivot.val = some selected)
    (row : Fin rows) :
    stage matrix pivot column row column = if row = pivot then 1 else 0 := by
  rw [stage, result]
  apply all_rows_pivot_column
  have one := (first_some_spec matrix column pivot.val selected result).2.1
  simpa only [swapRows, ite_true] using one

theorem stage_keeps_prior_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows)
    (column previous : Fin columns)
    (tailZero : ∀ row : Fin rows, pivot.val ≤ row.val → matrix row previous = 0)
    (row : Fin rows) :
    stage matrix pivot column row previous = matrix row previous := by
  cases result : first matrix column pivot.val with
  | none => simp only [stage, result]
  | some selected =>
      have after := (first_some_spec matrix column pivot.val selected result).1
      have pivotZero := tailZero pivot le_rfl
      have selectedZero := tailZero selected after
      have swappedZero : swapRows matrix pivot selected pivot previous = 0 := by
        simpa only [swapRows, ite_true] using selectedZero
      rw [stage, result]
      exact (sweep_keeps_column _ pivot column previous (List.finRange rows)
        swappedZero row).trans
          (swap_keeps_equal_column matrix pivot selected previous
            (pivotZero.trans selectedZero.symm) row)

theorem stage_skipped_column {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows)
    (column : Fin columns) (absent : first matrix column pivot.val = none) :
    stage matrix pivot column = matrix ∧
      ∀ row : Fin rows, pivot.val ≤ row.val → matrix row column = 0 := by
  exact ⟨by simp only [stage, absent], (first_none_iff matrix column pivot.val).mp absent⟩

theorem stage_preserves_span {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows) (column : Fin columns) :
    rowSpan (stage matrix pivot column) = rowSpan matrix := by
  rw [← stage_trace_exec]
  exact operations_preserve_span matrix _

theorem stage_preserves_kernel {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows) (column : Fin columns) :
    LinearMap.ker (rowMap (stage matrix pivot column)) = LinearMap.ker (rowMap matrix) := by
  rw [← stage_trace_exec]
  exact applyOperations_preserves_kernel matrix _

theorem stage_computed_provenance {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows) (column : Fin columns) :
    stage matrix pivot column = combinedRows matrix
      (applyOperations (identityCoefficients rows) (stageTrace matrix pivot column)) := by
  rw [← stage_trace_exec]
  exact computed_provenance matrix _

theorem stage_provenance_from {sourceRows rows columns : Nat}
    (source : Fin sourceRows → Fin columns → ZMod 2)
    (coefficients : Fin rows → Fin sourceRows → ZMod 2)
    (pivot : Fin rows) (column : Fin columns) :
    stage (combinedRows source coefficients) pivot column =
      combinedRows source (applyOperations coefficients
        (stageTrace (combinedRows source coefficients) pivot column)) := by
  rw [← stage_trace_exec, operations_combined]

theorem stage_work_bound {rows columns : Nat}
    (matrix : Fin rows → Fin columns → ZMod 2) (pivot : Fin rows) (column : Fin columns) :
    (stageTrace matrix pivot column).length ≤ rows + 1 := by
  cases result : first matrix column pivot.val with
  | none => simp only [stageTrace, result, List.length_nil, Nat.zero_le]
  | some selected =>
      simpa only [stageTrace, result, List.length_cons] using
        Nat.succ_le_succ (all_rows_work_bound (swapRows matrix pivot selected) pivot column)

end Cryptopals.BinaryPivotSearch
