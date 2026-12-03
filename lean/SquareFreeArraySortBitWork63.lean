import SquareFreeCoveredWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Account for native array-list insertion shifts at every recursive
square-free layer. Source Python and C# manually process the tail first and
insert before the first entry with non-smaller multiplicity. -/
namespace Cryptopals.SquareFreeArraySortBitWork63

open GF128WordPolynomial SquareFreeSource63 SquareFreeDegreeBudget63
open StableMultiplicitySort63

abbrev Entry := SquareFreeSource63.Entry

structure Work where
  entries : List Entry
  shifted : Nat

def insertWithShifts (entry : Entry) : List Entry → Work
  | [] => ⟨[entry], 0⟩
  | head :: rest =>
      if entry.2 ≤ head.2 then
        ⟨entry :: head :: rest, (head :: rest).length⟩
      else
        let later := insertWithShifts entry rest
        ⟨head :: later.entries, later.shifted⟩

theorem insert_result (entry : Entry) (entries : List Entry) :
    (insertWithShifts entry entries).entries =
      StableMultiplicitySort63.insert entry entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : entry.2 ≤ head.2
      · simp [insertWithShifts, StableMultiplicitySort63.insert, compared]
      · simp [insertWithShifts, StableMultiplicitySort63.insert, compared, ih]

theorem insert_shifted_le (entry : Entry) (entries : List Entry) :
    (insertWithShifts entry entries).shifted ≤ entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : entry.2 ≤ head.2
      · simp [insertWithShifts, compared]
      · simp [insertWithShifts, compared]
        omega

def sortWithShifts : List Entry → Work
  | [] => ⟨[], 0⟩
  | head :: rest =>
      let tail := sortWithShifts rest
      let inserted := insertWithShifts head tail.entries
      ⟨inserted.entries, tail.shifted + inserted.shifted⟩

theorem sort_result (entries : List Entry) :
    (sortWithShifts entries).entries =
      StableMultiplicitySort63.sort entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      simp only [sortWithShifts, StableMultiplicitySort63.sort]
      rw [insert_result, ih]

theorem sort_length (entries : List Entry) :
    (sortWithShifts entries).entries.length = entries.length := by
  rw [sort_result]
  exact StableMultiplicitySort63.sort_length entries

theorem sort_shifted_le_square (entries : List Entry) :
    (sortWithShifts entries).shifted ≤ entries.length * entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      let tail := sortWithShifts rest
      have tailLength : tail.entries.length = rest.length := sort_length rest
      have inserted := insert_shifted_le head tail.entries
      rw [tailLength] at inserted
      have tailCost : tail.shifted ≤ rest.length * rest.length := by
        simpa [tail] using ih
      change tail.shifted +
          (insertWithShifts head tail.entries).shifted ≤
        (rest.length + 1) * (rest.length + 1)
      nlinarith

theorem node_shifted_le (input : Input) :
    (sortWithShifts (candidateEntries input)).shifted ≤
      (denote input.value).natDegree ^ 2 := by
  have shifts := sort_shifted_le_square (candidateEntries input)
  have length := candidate_length input
  have output := run_layer_bound input
  rw [length] at shifts
  have squared := Nat.mul_self_le_mul_self output
  nlinarith

/-- The source sorts at each recursive square-root layer. -/
def shiftWork (input : Input) : Nat :=
  if remaining input = [1] then
    (sortWithShifts (candidateEntries input)).shifted
  else
    (sortWithShifts (candidateEntries input)).shifted +
      shiftWork (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem whole_shift_work_le (input : Input) :
    shiftWork input ≤ 2 * (denote input.value).natDegree ^ 2 := by
  rw [shiftWork]
  split_ifs with unit
  · have current := node_shifted_le input
    nlinarith
  · have current := node_shifted_le input
    have later := whole_shift_work_le (rootInput input)
    have half := root_degree_bound input
    have squared := Nat.mul_self_le_mul_self half
    nlinarith
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

/-- Existing source-shaped comparator and list-cell counts, plus the native
array shifts. A cell/comparison is charged 128 bit positions, and shifting a
factor reference is charged 1024 positions. Overlap is conservative. -/
def fullSortBitCharge (input : Input) : Nat :=
  128 * (SquareFreeSortCellWork63.sortCellWork input + sortWork input) +
    1024 * shiftWork input

theorem full_sort_bit_charge_le (input : Input) :
    fullSortBitCharge input ≤
      2816 * (denote input.value).natDegree ^ 2 := by
  have cells := SquareFreeSortCellWork63.whole_sort_cells_le input
  have comparisons := whole_sort_comparisons input
  have shifts := whole_shift_work_le input
  unfold fullSortBitCharge
  omega

theorem degree_four_full_sort_bit_cap (input : Input)
    (small : (denote input.value).natDegree ≤ 4) :
    fullSortBitCharge input ≤ 45056 := by
  have bound := full_sort_bit_charge_le input
  have square : (denote input.value).natDegree ^ 2 ≤ 16 := by nlinarith
  nlinarith

end Cryptopals.SquareFreeArraySortBitWork63