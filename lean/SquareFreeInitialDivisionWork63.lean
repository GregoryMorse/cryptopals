import SquareFreeYunDivisionRunWork63
import SquareFreePrimitiveRunWork63
import GF128WordDivisionBitWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeInitialDivisionWork63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open GF128WordDivisionCellWork63 GF128WordDivisionBitWork63
open SquareFreeSource63 SquareFreePrimitiveRunWork63
open SquareFreeYunDivisionWork63 SquareFreeGcdCellRunWork63

abbrev Word := GF128Bit.Word

theorem repeated_part_length_le_input (value : List Word) :
    (repeatedPartWords value).length ≤ value.length := by
  change (sharedWords value (derivativeWords value)).length ≤ value.length
  exact (shared_words_length_le _ _).trans
    (max_le le_rfl (derivative_length_le_input value))

theorem initial_division_quotient_is_source (input : Input) :
    (divideWords input.value (repeatedPartWords input.value)
      (repeatedPart_trim_nonempty input.value input.nonempty)).1 =
        (YunSource63.initial input.value input.nonempty input.monic).algebra.remaining :=
  rfl

/-- The initial repeated-part quotient is a third source division at each
    square-free recursion layer, before the active Yun rounds begin. -/
def initialCells (input : Input) : Nat :=
  let dividend := input.value
  let divisor := repeatedPartWords dividend
  let nonempty := repeatedPart_trim_nonempty dividend input.nonempty
  loopCellVisits (trimWords dividend).length (trimWords divisor)
    nonempty (trimWords dividend)
    (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0)

def initialMultiplications (input : Input) : Nat :=
  fieldMultiplicationCharge input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)

def initialInversions (input : Input) : Nat :=
  fieldInverseCharge input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)

def initialBitCharge (input : Input) : Nat :=
  (divideWordsWithBitWork input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)).bitCharge

theorem initial_cells_le (input : Input) (width : Nat)
    (bounded : input.value.length ≤ width) :
    initialCells input ≤
      width * (width * width + 2 * width + 1) := by
  have divisorBound :=
    (repeated_part_length_le_input input.value).trans bounded
  have original := divide_words_cell_visits_input_le
    input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)
  exact original.trans (by gcongr)

theorem initial_multiplications_le (input : Input) (width : Nat)
    (bounded : input.value.length ≤ width) :
    initialMultiplications input ≤ width * (width + 2) := by
  have divisorBound :=
    (repeated_part_length_le_input input.value).trans bounded
  have original := field_multiplication_charge_le
    input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)
  exact original.trans (by gcongr)

theorem initial_inversions_le (input : Input) (width : Nat)
    (bounded : input.value.length ≤ width) :
    initialInversions input ≤ 2 * width :=
  (field_inverse_charge_le input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)).trans
      (Nat.mul_le_mul_left 2 bounded)

theorem initial_bit_charge_le (input : Input) (width : Nat)
    (bounded : input.value.length ≤ width) :
    initialBitCharge input ≤
      width * ((width + 514) * BitCap) := by
  have divisorBound :=
    (repeated_part_length_le_input input.value).trans bounded
  have original := divide_words_bit_charge_le
    input.value (repeatedPartWords input.value)
    (repeatedPart_trim_nonempty input.value input.nonempty)
  exact original.trans (by gcongr)

/-- One initial quotient at every actual square-free root layer. -/
def runInputs (input : Input) : List Input :=
  if remaining input = [1] then [input]
  else input :: runInputs (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_inputs_length (input : Input) :
    (runInputs input).length = (run input).roots + 1 := by
  rw [runInputs, run]
  simp only [remaining_check, dite_true]
  split
  · rfl
  · have later := run_inputs_length (rootInput input)
    simp only [List.length_cons]
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem run_inputs_width (input : Input) (width : Nat)
    (bounded : (denote input.value).natDegree + 2 ≤ width) :
    ∀ layer ∈ runInputs input, layer.value.length ≤ width := by
  intro layer present
  have ownWidth := input_length_eq_degree input
  have firstBound : input.value.length ≤ width := by omega
  by_cases unit : remaining input = [1]
  · rw [runInputs] at present
    simp only [unit, ite_true, List.mem_singleton] at present
    subst layer
    exact firstBound
  · rw [runInputs] at present
    simp only [unit, ite_false, List.mem_cons] at present
    rcases present with head | child
    · subst layer
      exact firstBound
    · have childDegree := root_degree_strict input unit
      have childBound : (denote (rootInput input).value).natDegree + 2 ≤
          width := by omega
      exact run_inputs_width (rootInput input) width childBound layer child
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem sum_charge_le (values : List Input) (charge : Input → Nat)
    (cap : Nat) (bounded : ∀ layer ∈ values, charge layer ≤ cap) :
    (values.map charge).sum ≤ cap * values.length := by
  induction values with
  | nil => simp
  | cons first rest ih =>
      have head := bounded first (by simp)
      have tailBound : ∀ layer ∈ rest, charge layer ≤ cap := by
        intro layer present
        exact bounded layer (by simp [present])
      have tail := ih tailBound
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      calc
        charge first + (rest.map charge).sum ≤
            cap + cap * rest.length := Nat.add_le_add head tail
        _ = cap * (rest.length + 1) := by ring

def totalInitialCells (input : Input) : Nat :=
  ((runInputs input).map initialCells).sum

def totalInitialMultiplications (input : Input) : Nat :=
  ((runInputs input).map initialMultiplications).sum

def totalInitialInversions (input : Input) : Nat :=
  ((runInputs input).map initialInversions).sum

def totalInitialBitCharge (input : Input) : Nat :=
  ((runInputs input).map initialBitCharge).sum

theorem total_initial_cells_le (input : Input) :
    totalInitialCells input ≤
      let width := (denote input.value).natDegree + 2
      (width * (width * width + 2 * width + 1)) *
        ((denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_inputs_width input width le_rfl
  have charged : ∀ layer ∈ runInputs input,
      initialCells layer ≤ width * (width * width + 2 * width + 1) := by
    intro layer member
    exact initial_cells_le layer width (allWidth layer member)
  have roots := run_root_degree_bound input
  calc
    totalInitialCells input ≤
        (width * (width * width + 2 * width + 1)) *
          (runInputs input).length := sum_charge_le _ _ _ charged
    _ = (width * (width * width + 2 * width + 1)) *
        ((run input).roots + 1) := by rw [run_inputs_length]
    _ ≤ (width * (width * width + 2 * width + 1)) *
        ((denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ (Nat.add_le_add_right roots 1)

theorem total_initial_multiplications_le (input : Input) :
    totalInitialMultiplications input ≤
      let width := (denote input.value).natDegree + 2
      (width * (width + 2)) *
        ((denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_inputs_width input width le_rfl
  have charged : ∀ layer ∈ runInputs input,
      initialMultiplications layer ≤ width * (width + 2) := by
    intro layer member
    exact initial_multiplications_le layer width (allWidth layer member)
  have roots := run_root_degree_bound input
  calc
    totalInitialMultiplications input ≤
        (width * (width + 2)) * (runInputs input).length :=
      sum_charge_le _ _ _ charged
    _ = (width * (width + 2)) * ((run input).roots + 1) := by
      rw [run_inputs_length]
    _ ≤ (width * (width + 2)) *
        ((denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ (Nat.add_le_add_right roots 1)

theorem total_initial_inversions_le (input : Input) :
    totalInitialInversions input ≤
      let width := (denote input.value).natDegree + 2
      (2 * width) * ((denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_inputs_width input width le_rfl
  have charged : ∀ layer ∈ runInputs input,
      initialInversions layer ≤ 2 * width := by
    intro layer member
    exact initial_inversions_le layer width (allWidth layer member)
  have roots := run_root_degree_bound input
  calc
    totalInitialInversions input ≤
        (2 * width) * (runInputs input).length :=
      sum_charge_le _ _ _ charged
    _ = (2 * width) * ((run input).roots + 1) := by
      rw [run_inputs_length]
    _ ≤ (2 * width) * ((denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ (Nat.add_le_add_right roots 1)

theorem total_initial_bit_charge_le (input : Input) :
    totalInitialBitCharge input ≤
      let width := (denote input.value).natDegree + 2
      (width * ((width + 514) * BitCap)) *
        ((denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_inputs_width input width le_rfl
  have charged : ∀ layer ∈ runInputs input,
      initialBitCharge layer ≤ width * ((width + 514) * BitCap) := by
    intro layer member
    exact initial_bit_charge_le layer width (allWidth layer member)
  have roots := run_root_degree_bound input
  calc
    totalInitialBitCharge input ≤
        (width * ((width + 514) * BitCap)) *
          (runInputs input).length := sum_charge_le _ _ _ charged
    _ = (width * ((width + 514) * BitCap)) *
        ((run input).roots + 1) := by rw [run_inputs_length]
    _ ≤ (width * ((width + 514) * BitCap)) *
        ((denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ (Nat.add_le_add_right roots 1)

end Cryptopals.SquareFreeInitialDivisionWork63
