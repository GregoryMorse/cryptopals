import SquareFreeSortCellWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeCandidateListWork63

open GF128WordPolynomial SquareFreeSource63 SquareFreeDegreeBudget63

abbrev Entry := SquareFreeSource63.Entry

/-- The source `double` inspects each entry, constructs one cons cell, and
    doubles one multiplicity. Cells count the two list actions;
    multiplication calls are counted separately below. -/
def doubleWithCells : List Entry → List Entry × Nat
  | [] => ([], 0)
  | entry :: rest =>
      let later := doubleWithCells rest
      ((entry.1, 2 * entry.2) :: later.1, later.2 + 2)

theorem double_with_cells_result (entries : List Entry) :
    (doubleWithCells entries).1 = double entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [doubleWithCells, double, List.map_cons]
      rw [ih]
      rfl

theorem double_with_cells_count (entries : List Entry) :
    (doubleWithCells entries).2 = 2 * entries.length := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [doubleWithCells, List.length_cons, ih]
      omega

/-- Prefix append inspects and reconstructs each prefix cell once. -/
def appendWithCells : List Entry → List Entry → List Entry × Nat
  | [], suffix => (suffix, 0)
  | entry :: rest, suffix =>
      let later := appendWithCells rest suffix
      (entry :: later.1, later.2 + 2)

theorem append_with_cells_result (front suffix : List Entry) :
    (appendWithCells front suffix).1 = front ++ suffix := by
  induction front with
  | nil => rfl
  | cons entry rest ih =>
      simp only [appendWithCells, List.cons_append]
      rw [ih]

theorem append_with_cells_count (front suffix : List Entry) :
    (appendWithCells front suffix).2 = 2 * front.length := by
  induction front with
  | nil => rfl
  | cons entry rest ih =>
      simp only [appendWithCells, List.length_cons, ih]
      omega

def candidateWithCells (input : Input) : List Entry × Nat :=
  if remaining input = [1] then ((extraction input).entries, 0)
  else
    let doubled := doubleWithCells (run (rootInput input)).entries
    let combined := appendWithCells (extraction input).entries doubled.1
    (combined.1, doubled.2 + combined.2)

theorem candidate_with_cells_result (input : Input) :
    (candidateWithCells input).1 = candidateEntries input := by
  by_cases unit : remaining input = [1]
  · simp [candidateWithCells, candidateEntries, unit]
  · simp only [candidateWithCells, candidateEntries, unit, ite_false]
    rw [append_with_cells_result, double_with_cells_result]

theorem candidate_with_cells_le (input : Input) :
    (candidateWithCells input).2 ≤
      2 * (candidateEntries input).length := by
  by_cases unit : remaining input = [1]
  · simp [candidateWithCells, unit]
  · simp only [candidateWithCells, candidateEntries, unit, ite_false]
    rw [append_with_cells_count, double_with_cells_count]
    simp only [List.length_append, double, List.length_map]
    omega

theorem node_candidate_cells_le (input : Input) :
    (candidateWithCells input).2 ≤
      2 * (denote input.value).natDegree := by
  have localCells := candidate_with_cells_le input
  have candidateLength := candidate_length input
  have outputLength := run_layer_bound input
  rw [candidateLength] at localCells
  omega

/-- Candidate construction at every recursive square-free root layer. -/
def candidateRunCells (input : Input) : Nat :=
  if remaining input = [1] then (candidateWithCells input).2
  else (candidateWithCells input).2 + candidateRunCells (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem whole_candidate_cells_le (input : Input) :
    candidateRunCells input ≤ 4 * (denote input.value).natDegree := by
  rw [candidateRunCells]
  split_ifs with unit
  · have current := node_candidate_cells_le input
    omega
  · have current := node_candidate_cells_le input
    have later := whole_candidate_cells_le (rootInput input)
    have half := root_degree_bound input
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

/-- Each mapped child entry performs exactly one source multiplicity doubling. -/
def candidateDoubleCalls (input : Input) : Nat :=
  if remaining input = [1] then 0
  else (run (rootInput input)).entries.length +
    candidateDoubleCalls (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem candidate_double_calls_le (input : Input) :
    candidateDoubleCalls input ≤
      2 * (denote input.value).natDegree := by
  rw [candidateDoubleCalls]
  split_ifs with unit
  · omega
  · have childOutput := run_layer_bound (rootInput input)
    have later := candidate_double_calls_le (rootInput input)
    have half := root_degree_bound input
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

end Cryptopals.SquareFreeCandidateListWork63
