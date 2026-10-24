import LllGramSchmidtConstruction62

set_option autoImplicit false

/-! Source-shaped Gram--Schmidt state. Coefficient rows store their used
strictly-below-diagonal prefix; no property is asserted of unused host
array cells. The inner loop computes each coefficient from the original
row and updates the projected state in the same pass. -/
namespace Cryptopals.LllGramSchmidtState62

open LllGramSchmidtUpdates62 LllProjectionLoop62 LllOrthogonalProjection62
open LllGramSchmidtConstruction62

structure State (n : Nat) where
  orthogonal : List (Vector n)
  coefficients : List (List Rat)
  norms : List Rat

def empty (n : Nat) : State n := ⟨[], [], []⟩

def projectAndCoefficients {n : Nat} (original : Vector n) :
    List (Vector n) → Vector n → Vector n × List Rat
  | [], state => (state, [])
  | u :: us, state =>
    let c := coefficient original u
    let tail := projectAndCoefficients original us (residual state u c)
    (tail.1, c :: tail.2)

def push {n : Nat} (state : State n) (original : Vector n) : State n :=
  let result := projectAndCoefficients original state.orthogonal original
  ⟨state.orthogonal ++ [result.1], state.coefficients ++ [result.2],
    state.norms ++ [norm result.1]⟩

def run {n : Nat} (rows : List (Vector n)) : State n := rows.foldl push (empty n)

def LengthCoherent {n : Nat} (state : State n) : Prop :=
  state.coefficients.map List.length = List.range state.orthogonal.length

theorem inner_loop_value {n : Nat} (original : Vector n)
    (previous : List (Vector n)) (state : Vector n) :
    projectAndCoefficients original previous state =
      (projectLoop original previous state, previous.map (coefficient original)) := by
  induction previous generalizing state with
  | nil => rfl
  | cons u us ih => simp only [projectAndCoefficients, ih, projectLoop, List.map_cons]

theorem fold_orthogonal {n : Nat} (rows : List (Vector n)) (state : State n) :
    (rows.foldl push state).orthogonal = rows.foldl extend state.orthogonal := by
  induction rows generalizing state with
  | nil => rfl
  | cons v vs ih =>
    rw [List.foldl_cons, ih, List.foldl_cons]
    simp only [push, inner_loop_value, extend]

theorem run_orthogonal {n : Nat} (rows : List (Vector n)) :
    (run rows).orthogonal = gramSchmidt rows := by
  exact fold_orthogonal rows (empty n)

theorem push_norms {n : Nat} (state : State n) (original : Vector n)
    (coherent : state.norms = state.orthogonal.map norm) :
    (push state original).norms = (push state original).orthogonal.map norm := by
  simp only [push, List.map_append, List.map_cons, List.map_nil, coherent]

theorem fold_norms {n : Nat} (rows : List (Vector n)) (state : State n)
    (coherent : state.norms = state.orthogonal.map norm) :
    (rows.foldl push state).norms = (rows.foldl push state).orthogonal.map norm := by
  induction rows generalizing state with
  | nil => exact coherent
  | cons v vs ih => exact ih (push state v) (push_norms state v coherent)

theorem run_norms {n : Nat} (rows : List (Vector n)) :
    (run rows).norms = (gramSchmidt rows).map norm := by
  rw [← run_orthogonal]
  exact fold_norms rows (empty n) rfl

theorem push_lengths {n : Nat} (state : State n) (original : Vector n)
    (coherent : LengthCoherent state) : LengthCoherent (push state original) := by
  unfold LengthCoherent at *
  simp only [push, inner_loop_value, List.map_append, List.map_cons, List.map_nil,
    List.length_map, List.length_append, List.length_cons, List.length_nil]
  rw [coherent, List.range_succ]

theorem fold_lengths {n : Nat} (rows : List (Vector n)) (state : State n)
    (coherent : LengthCoherent state) : LengthCoherent (rows.foldl push state) := by
  induction rows generalizing state with
  | nil => exact coherent
  | cons v vs ih => exact ih (push state v) (push_lengths state v coherent)

theorem run_lengths {n : Nat} (rows : List (Vector n)) :
    (run rows).coefficients.map List.length = List.range rows.length := by
  have result := fold_lengths rows (empty n) (by rfl)
  change (run rows).coefficients.map List.length = List.range (run rows).orthogonal.length
    at result
  simpa only [run_orthogonal, gram_length] using result

theorem coefficient_row_count {n : Nat} (rows : List (Vector n)) :
    (run rows).coefficients.length = rows.length := by
  have result := congrArg List.length (run_lengths rows)
  simpa only [List.length_map, List.length_range] using result

theorem coefficient_column_count {n : Nat} (rows : List (Vector n))
    (index : Nat) (bound : index < rows.length) :
    ((run rows).coefficients[index]'(by rw [coefficient_row_count]; exact bound)).length =
      index := by
  have hmu : index < (run rows).coefficients.length := by
    rw [coefficient_row_count]
    exact bound
  have result := congrArg (fun lengths : List Nat => lengths[index]!) (run_lengths rows)
  simpa [getElem!_pos, bound, hmu] using result

theorem run_append {n : Nat} (rows : List (Vector n)) (original : Vector n) :
    run (rows ++ [original]) = push (run rows) original := by
  simp only [run, List.foldl_append, List.foldl_cons, List.foldl_nil]

theorem latest_coefficient_row {n : Nat} (rows : List (Vector n)) (original : Vector n) :
    (run (rows ++ [original])).coefficients =
      (run rows).coefficients ++ [(gramSchmidt rows).map (coefficient original)] := by
  rw [run_append]
  simp only [push, inner_loop_value, run_orthogonal]

theorem run_norms_positive {n : Nat} (rows : List (Vector n))
    (independent : LinearIndependent Rat (fun i : Fin rows.length => rows[i])) :
    ∀ value ∈ (run rows).norms, 0 < value := by
  rw [run_norms]
  intro value member
  obtain ⟨u, contained, rfl⟩ := List.mem_map.mp member
  exact (gram_orthogonal_positive rows independent).2 u contained

theorem latest_row_reconstruction {n : Nat} (state : State n) (original : Vector n) :
    (projectAndCoefficients original state.orthogonal original).1 +
      (state.orthogonal.map (fun u => coefficient original u • u)).sum = original := by
  rw [inner_loop_value, project_loop_value]
  exact sub_add_cancel _ _

theorem fold_coefficient_prefix {n : Nat} (rows : List (Vector n)) (state : State n) :
    ∃ remaining, (rows.foldl push state).coefficients = state.coefficients ++ remaining := by
  induction rows generalizing state with
  | nil => exact ⟨[], by simp⟩
  | cons v vs ih =>
    obtain ⟨remaining, output⟩ := ih (push state v)
    refine ⟨(projectAndCoefficients v state.orthogonal v).2 :: remaining, ?_⟩
    rw [List.foldl_cons, output]
    simp only [push, List.append_assoc, List.singleton_append]

theorem coefficients_append_take {n : Nat} (rows remaining : List (Vector n)) :
    (run (rows ++ remaining)).coefficients.take rows.length = (run rows).coefficients := by
  simp only [run, List.foldl_append]
  change (remaining.foldl push (run rows)).coefficients.take rows.length =
    (run rows).coefficients
  obtain ⟨tail, output⟩ := fold_coefficient_prefix remaining (run rows)
  rw [output, ← coefficient_row_count rows, List.take_left]

theorem coefficients_take {n : Nat} (rows : List (Vector n)) (count : Nat)
    (bound : count ≤ rows.length) :
    (run rows).coefficients.take count = (run (rows.take count)).coefficients := by
  have result := coefficients_append_take (rows.take count) (rows.drop count)
  simpa only [List.take_append_drop, List.length_take, Nat.min_eq_left bound] using result

theorem coefficient_row_option {n : Nat} (rows : List (Vector n))
    (index : Nat) (bound : index < rows.length) :
    (run rows).coefficients[index]? =
      some ((gramSchmidt (rows.take index)).map (coefficient rows[index])) := by
  have prefixCount : (run (rows.take index)).coefficients.length = index := by
    rw [coefficient_row_count, List.length_take, Nat.min_eq_left (Nat.le_of_lt bound)]
  have takenRows := coefficients_take rows (index + 1) (by omega)
  rw [List.take_succ_eq_append_getElem bound, latest_coefficient_row] at takenRows
  have freshLookup :
      ((run (rows.take index)).coefficients ++
        [(gramSchmidt (rows.take index)).map (coefficient rows[index])])[index]? =
      some ((gramSchmidt (rows.take index)).map (coefficient rows[index])) := by
    simpa only [prefixCount] using
      (List.getElem?_concat_length (l := (run (rows.take index)).coefficients)
        (a := (gramSchmidt (rows.take index)).map (coefficient rows[index])))
  have result := congrArg (fun table : List (List Rat) => table[index]?) takenRows
  rw [List.getElem?_take_of_succ, freshLookup] at result
  exact result

theorem used_coefficient_value {n : Nat} (rows : List (Vector n))
    (row column : Nat) (hr : row < rows.length) (hc : column < row) :
    ((run rows).coefficients[row]'(by rw [coefficient_row_count]; exact hr))[column]'
        (by rw [coefficient_column_count rows row hr]; exact hc) =
      coefficient rows[row] ((gramSchmidt rows)[column]'(by rw [gram_length]; omega)) := by
  have hrow : row < (run rows).coefficients.length := by
    rw [coefficient_row_count]
    exact hr
  have result := coefficient_row_option rows row hr
  rw [List.getElem?_eq_getElem hrow] at result
  have rowValue := Option.some.inj result
  have prefixBound : column < (gramSchmidt (rows.take row)).length := by
    rw [gram_length, List.length_take]
    omega
  have orthogonalEntry :
      (gramSchmidt (rows.take row))[column]'prefixBound =
        (gramSchmidt rows)[column]'(by rw [gram_length]; omega) := by
    have sampled := congrArg (fun values : List (Vector n) => values[column]?)
      (gram_take rows row)
    rw [List.getElem?_take_of_lt hc,
      List.getElem?_eq_getElem (by rw [gram_length]; omega),
      List.getElem?_eq_getElem prefixBound] at sampled
    exact (Option.some.inj sampled).symm
  have sampled := congrArg (fun values : List Rat => values[column]?) rowValue
  rw [List.getElem?_eq_getElem (by rw [coefficient_column_count rows row hr]; exact hc),
    List.getElem?_map, List.getElem?_eq_getElem prefixBound] at sampled
  have scalarValue := Option.some.inj sampled
  exact scalarValue.trans (congrArg (coefficient rows[row]) orthogonalEntry)

theorem zip_weights {n : Nat} (rows : List (Vector n)) (weights : Vector n → Rat) :
    (rows.zip (rows.map weights)).map (fun pair => pair.2 • pair.1) =
      rows.map (fun u => weights u • u) := by
  induction rows with
  | nil => rfl
  | cons u us ih => simpa using congrArg (List.cons (weights u • u)) ih

theorem run_row_value {n : Nat} (rows : List (Vector n))
    (index : Nat) (bound : index < rows.length) :
    (run rows).orthogonal[index]'(by rw [run_orthogonal, gram_length]; exact bound) =
      projectLoop rows[index] (gramSchmidt (rows.take index)) rows[index] := by
  have result := congrArg (fun values : List (Vector n) => values[index]?)
    (run_orthogonal rows)
  rw [List.getElem?_eq_getElem (by rw [run_orthogonal, gram_length]; exact bound),
    List.getElem?_eq_getElem (by rw [gram_length]; exact bound)] at result
  exact (Option.some.inj result).trans (gram_row_formula rows index bound)

theorem run_row_reconstruction {n : Nat} (rows : List (Vector n))
    (index : Nat) (bound : index < rows.length) :
    (run rows).orthogonal[index]'(by rw [run_orthogonal, gram_length]; exact bound) +
      List.sum (List.map (fun pair : Vector n × Rat => pair.2 • pair.1)
        (List.zip ((run rows).orthogonal.take index)
          ((run rows).coefficients[index]'(by rw [coefficient_row_count]; exact bound)))) =
      rows[index] := by
  have rowValue := run_row_value rows index bound
  have coefficients := coefficient_row_option rows index bound
  rw [List.getElem?_eq_getElem (by rw [coefficient_row_count]; exact bound)] at coefficients
  have coefficientValue := Option.some.inj coefficients
  have previousRows : (run rows).orthogonal.take index = gramSchmidt (rows.take index) := by
    rw [run_orthogonal, gram_take]
  rw [rowValue, previousRows, coefficientValue, zip_weights, project_loop_value]
  exact sub_add_cancel _ _

end Cryptopals.LllGramSchmidtState62
