import LllGramSchmidtState62

set_option autoImplicit false

/-! The source zero-norm guard, with no assumed successful execution.
Independent nonempty input passes every guard and returns the proved
Gram--Schmidt state. Accepted arbitrary input refines that same program. -/
namespace Cryptopals.LllGramSchmidtGuard62

open LllGramSchmidtUpdates62 LllProjectionLoop62 LllOrthogonalProjection62
open LllGramSchmidtConstruction62 LllGramSchmidtState62

def checkedFold {n : Nat} : List (Vector n) → State n → Option (State n)
  | [], state => some state
  | original :: remaining, state =>
    let result := projectAndCoefficients original state.orthogonal original
    if norm result.1 = 0 then none else checkedFold remaining (push state original)

def checkedRun {n : Nat} : List (Vector n) → Option (State n)
  | [] => none
  | original :: remaining => checkedFold (original :: remaining) (empty n)

theorem checked_fold_refines {n : Nat} (rows : List (Vector n)) (state output : State n)
    (accepted : checkedFold rows state = some output) :
    output = rows.foldl push state := by
  induction rows generalizing state with
  | nil => exact (Option.some.inj accepted).symm
  | cons v vs ih =>
    rw [checkedFold] at accepted
    split at accepted
    · contradiction
    · exact ih (push state v) accepted

theorem checked_run_refines {n : Nat} (rows : List (Vector n)) (output : State n)
    (accepted : checkedRun rows = some output) : output = run rows := by
  cases rows with
  | nil => contradiction
  | cons v vs => exact checked_fold_refines (v :: vs) (empty n) output accepted

theorem checked_fold_complete {n : Nat} (remaining originals : List (Vector n))
    (state : State n) (span : spanRows state.orthogonal = spanRows originals)
    (independent : PrefixIndependent (originals ++ remaining)) :
    checkedFold remaining state = some (remaining.foldl push state) := by
  induction remaining generalizing originals state with
  | nil => rfl
  | cons v vs ih =>
    have absent : v ∉ spanRows originals := by
      have atIndex := independent originals.length (by simp)
      simpa using atIndex
    have absentOrthogonal : v ∉ spanRows state.orthogonal := by rwa [span]
    have positive := independent_residual_positive v state.orthogonal absentOrthogonal
    have nextSpan : spanRows (push state v).orthogonal = spanRows (originals ++ [v]) := by
      simp only [push, inner_loop_value]
      rw [projection_span, span_rows_append, span_rows_append, span]
    have nextIndependent : PrefixIndependent ((originals ++ [v]) ++ vs) := by
      simpa only [List.append_assoc, List.singleton_append] using independent
    change (if norm (projectAndCoefficients v state.orthogonal v).1 = 0 then none
      else checkedFold vs (push state v)) = some (vs.foldl push (push state v))
    rw [inner_loop_value, ite_eq_right (ne_of_gt positive)]
    exact ih (originals ++ [v]) (push state v) nextSpan nextIndependent

theorem checked_run_complete {n : Nat} (rows : List (Vector n)) (nonempty : rows ≠ [])
    (independent : LinearIndependent Rat (fun i : Fin rows.length => rows[i])) :
    checkedRun rows = some (run rows) := by
  cases rows with
  | nil => contradiction
  | cons v vs =>
    exact checked_fold_complete (v :: vs) [] (empty n) rfl
      (independent_prefixes (v :: vs) independent)

theorem checked_run_rejects_empty (n : Nat) : checkedRun ([] : List (Vector n)) = none := rfl

theorem checked_fold_orthogonal_positive {n : Nat} (rows : List (Vector n))
    (state output : State n) (orthogonal : Orthogonal state.orthogonal)
    (positive : ∀ u ∈ state.orthogonal, 0 < norm u)
    (accepted : checkedFold rows state = some output) :
    Orthogonal output.orthogonal ∧ ∀ u ∈ output.orthogonal, 0 < norm u := by
  induction rows generalizing state with
  | nil =>
    have equal : state = output := Option.some.inj accepted
    subst output
    exact ⟨orthogonal, positive⟩
  | cons v vs ih =>
    change (if norm (projectAndCoefficients v state.orthogonal v).1 = 0 then none
      else checkedFold vs (push state v)) = some output at accepted
    rw [inner_loop_value] at accepted
    split at accepted
    · contradiction
    · rename_i nonzero
      have projectedPositive : 0 < norm (projectLoop v state.orthogonal v) :=
        lt_of_le_of_ne (norm_nonnegative _) (fun equal => nonzero equal.symm)
      have nextOrthogonal : Orthogonal (push state v).orthogonal := by
        simp only [push, inner_loop_value]
        exact append_projected_orthogonal v state.orthogonal orthogonal
          (fun u member => ne_of_gt (positive u member))
      have nextPositive : ∀ u ∈ (push state v).orthogonal, 0 < norm u := by
        intro u member
        simp only [push, inner_loop_value] at member
        rcases List.mem_append.mp member with old | fresh
        · exact positive u old
        · have same : u = projectLoop v state.orthogonal v := by simpa using fresh
          rw [same]
          exact projectedPositive
      exact ih (push state v) nextOrthogonal nextPositive accepted

theorem checked_run_orthogonal_positive {n : Nat} (rows : List (Vector n))
    (output : State n) (accepted : checkedRun rows = some output) :
    Orthogonal output.orthogonal ∧ ∀ u ∈ output.orthogonal, 0 < norm u := by
  cases rows with
  | nil => contradiction
  | cons v vs =>
    exact checked_fold_orthogonal_positive (v :: vs) (empty n) output
      (by simp [Orthogonal, empty]) (by simp [empty]) accepted

theorem checked_run_contract {n : Nat} (rows : List (Vector n)) (nonempty : rows ≠ [])
    (independent : LinearIndependent Rat (fun i : Fin rows.length => rows[i])) :
    ∃ output, checkedRun rows = some output ∧
      output.orthogonal.length = rows.length ∧
      output.coefficients.map List.length = List.range rows.length ∧
      output.norms = output.orthogonal.map norm ∧
      Orthogonal output.orthogonal ∧
      (∀ value ∈ output.norms, 0 < value) ∧ spanRows output.orthogonal = spanRows rows := by
  refine ⟨run rows, checked_run_complete rows nonempty independent, ?_,
    run_lengths rows, ?_, ?_, run_norms_positive rows independent, ?_⟩
  · rw [run_orthogonal, gram_length]
  · rw [run_norms, run_orthogonal]
  · rw [run_orthogonal]
    exact (gram_orthogonal_positive rows independent).1
  · rw [run_orthogonal, gram_span]

end Cryptopals.LllGramSchmidtGuard62
