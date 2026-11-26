import SquareFreeDegreeBudget63

set_option autoImplicit false

namespace Cryptopals.SquareFreeSortCellWork63

open GF128WordPolynomial SquareFreeSource63 SquareFreeDegreeBudget63
open StableMultiplicitySort63

abbrev Entry := SquareFreeSource63.Entry

/-- A branch inspection visits one head cell. Insertion constructs one cell
    at the empty or recursive branch, and two at the before-head branch. -/
def insertWithCells (entry : Entry) : List Entry → List Entry × Nat
  | [] => ([entry], 1)
  | head :: rest =>
      if entry.2 ≤ head.2 then (entry :: head :: rest, 3)
      else
        let later := insertWithCells entry rest
        (head :: later.1, later.2 + 2)

theorem insert_with_cells_result (entry : Entry) (entries : List Entry) :
    (insertWithCells entry entries).1 =
      StableMultiplicitySort63.insert entry entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      simp only [insertWithCells, StableMultiplicitySort63.insert]
      split
      · rfl
      · exact congrArg (List.cons head) ih

theorem insert_with_cells_le (entry : Entry) (entries : List Entry) :
    (insertWithCells entry entries).2 ≤ 3 * (entries.length + 1) := by
  induction entries with
  | nil => simp [insertWithCells]
  | cons head rest ih =>
      simp only [insertWithCells, List.length_cons]
      split
      · omega
      · omega

/-- Instrument the exact recursive stable insertion sort. -/
def sortWithCells : List Entry → List Entry × Nat
  | [] => ([], 0)
  | head :: rest =>
      let tail := sortWithCells rest
      let inserted := insertWithCells head tail.1
      (inserted.1, tail.2 + inserted.2)

theorem sort_with_cells_result (entries : List Entry) :
    (sortWithCells entries).1 = sort entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      simp only [sortWithCells, sort]
      rw [insert_with_cells_result, ih]

theorem sort_with_cells_le (entries : List Entry) :
    (sortWithCells entries).2 ≤ 3 * entries.length ^ 2 := by
  induction entries with
  | nil => decide
  | cons head rest ih =>
      have inserted :
          (insertWithCells head (sortWithCells rest).1).2 ≤
            3 * (rest.length + 1) := by
        simpa only [sort_with_cells_result, sort_length] using
          insert_with_cells_le head (sortWithCells rest).1
      simp only [sortWithCells, List.length_cons]
      nlinarith

theorem node_sort_cells_le (input : Input) :
    (sortWithCells (candidateEntries input)).2 ≤
      3 * (denote input.value).natDegree ^ 2 := by
  have cells := sort_with_cells_le (candidateEntries input)
  have length := candidate_length input
  have output := run_layer_bound input
  rw [length] at cells
  have squared := Nat.mul_self_le_mul_self output
  nlinarith

/-- One source sort at every recursive square-free root layer. -/
def sortCellWork (input : Input) : Nat :=
  if remaining input = [1] then
    (sortWithCells (candidateEntries input)).2
  else
    (sortWithCells (candidateEntries input)).2 +
      sortCellWork (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem whole_sort_cells_le (input : Input) :
    sortCellWork input ≤ 4 * (denote input.value).natDegree ^ 2 := by
  rw [sortCellWork]
  split_ifs with unit
  · have current := node_sort_cells_le input
    nlinarith
  · have current := node_sort_cells_le input
    have later := whole_sort_cells_le (rootInput input)
    have half := root_degree_bound input
    have squared := Nat.mul_self_le_mul_self half
    nlinarith
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

end Cryptopals.SquareFreeSortCellWork63
