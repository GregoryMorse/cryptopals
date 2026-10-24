import LllDecompositionUnique62

set_option autoImplicit false

/-! The fresh source checker: guarded manual Gram--Schmidt followed by
finite size and Lovasz scans. Both host routes use these index ranges and
delta=99/100. No supplied checker result is assumed. -/
namespace Cryptopals.LllFreshChecker62

open LllReductionState62 LllReducedPrefix62 LllStateInitialization62
open LllDecompositionUnique62 LllCompleteReduction62

def sizeScan {m n : Nat} (state : State m n) : Bool :=
  (List.finRange m).all fun row => (List.finRange row.val).all fun column =>
    decide (|state.mu row ⟨column.val, lt_trans column.isLt row.isLt⟩| ≤ (1 : Rat) / 2)

def lovaszScan {m n : Nat} (state : State m n) : Bool :=
  (List.finRange m).all fun row => if 0 < row.val then
    decide (state.norms row ≥
      (LllIteration62.delta - state.mu row (previous row) * state.mu row (previous row)) *
        state.norms (previous row)) else true

def scan {m n : Nat} (state : State m n) : Bool := sizeScan state && lovaszScan state

def fromTables {m n : Nat} (basis : Fin m → Fin n → Int) (data : LllGramSchmidtState62.State n) : State m n :=
  { basis := basis
    orthogonal := fun row => data.orthogonal[row.val]!
    mu := fun row column => (data.coefficients[row.val]!)[column.val]!
    norms := fun row => data.norms[row.val]! }

def sourceCheck {m n : Nat} (basis : Fin m → Fin n → Int) : Option Bool :=
  if m = 0 ∨ n = 0 then none
  else (LllGramSchmidtGuard62.checkedRun (sourceRows basis)).map (fun data => scan (fromTables basis data))

theorem size_scan_true_iff {m n : Nat} (state : State m n) :
    sizeScan state = true ↔ ∀ row column : Fin m, column < row → |state.mu row column| ≤ (1 : Rat) / 2 := by
  constructor
  · intro accepted row column before
    have rowAccepted := List.all_eq_true.mp accepted row (by simp)
    have columnAccepted := List.all_eq_true.mp rowAccepted ⟨column.val, before⟩ (by simp)
    exact of_decide_eq_true columnAccepted
  · intro sized
    apply List.all_eq_true.mpr
    intro row _
    apply List.all_eq_true.mpr
    intro column _
    apply decide_eq_true
    exact sized row ⟨column.val, lt_trans column.isLt row.isLt⟩ column.isLt

theorem lovasz_scan_true_iff {m n : Nat} (state : State m n) :
    lovaszScan state = true ↔ ∀ row : Fin m, 0 < row.val → passes state row := by
  constructor
  · intro accepted row positive
    have rowAccepted := List.all_eq_true.mp accepted row (by simp)
    simpa only [positive, ite_true, decide_eq_true_eq, passes] using rowAccepted
  · intro reduced
    apply List.all_eq_true.mpr
    intro row _
    by_cases positive : 0 < row.val
    · simp only [positive, ite_true, decide_eq_true_eq]
      exact reduced row positive
    · simp only [positive, ite_false]

theorem scan_true_iff {m n : Nat} (state : State m n) : scan state = true ↔ IsReduced state := by
  rw [scan, Bool.and_eq_true, size_scan_true_iff, lovasz_scan_true_iff]
  rfl

theorem source_tables_state {m n : Nat} (basis : Fin m → Fin n → Int) :
    fromTables basis (sourceData basis) = initialState basis := rfl

theorem source_check_independent {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (nonempty : 0 < m) (columns : 0 < n) :
    sourceCheck basis = some true ↔ IsReduced (initialState basis) := by
  have dimensions : ¬(m = 0 ∨ n = 0) := by omega
  unfold sourceCheck
  rw [ite_eq_right dimensions, initialization_guard_returns basis nonempty independent]
  simpa only [Option.map_some, Option.some.injEq, source_tables_state] using scan_true_iff (initialState basis)

theorem source_check_matches_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (nonempty : 0 < m) (columns : 0 < n) : sourceCheck state.basis = some true ↔ IsReduced state := by
  rw [source_check_independent state.basis (rational_basis_independent state valid) nonempty columns]
  exact (fresh_reducedness_iff state valid).symm

theorem total_output_check {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (nonempty : 0 < m) (columns : 0 < n) :
    sourceCheck (reduceIndependent basis independent).state.basis = some true := by
  exact (source_check_matches_valid _ (reduction_correct basis independent).1 nonempty columns).mpr
    (reduction_returns_reduced basis independent)

theorem reject_empty_dimensions {m n : Nat} (basis : Fin m → Fin n → Int) (empty : m = 0 ∨ n = 0) :
    sourceCheck basis = none := by simp only [sourceCheck, empty, ite_true]

end Cryptopals.LllFreshChecker62
