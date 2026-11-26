import SquareFreeYunDivisionWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeYunDivisionRunWork63

open GF128WordPolynomial SquareFreeSource63
open SquareFreeYunDivisionWork63

/-- One source state for each active Yun round. -/
def loopStates (state : YunSource63.State) : List YunSource63.State :=
  if _unit : state.algebra.remaining = [1] then []
  else state :: loopStates (YunSource63.step state)
  termination_by YunSource63.measure state
  decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_states_length (state : YunSource63.State) :
    (loopStates state).length = (YunSource63.loop state).rounds := by
  rw [loopStates, YunSource63.loop]
  split
  · rfl
  · have later := loop_states_length (YunSource63.step state)
    simp only [List.length_cons]
    omega
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_states_width (state : YunSource63.State) (width : Nat)
    (bounded : YunSource63.measure state ≤ width) :
    ∀ current ∈ loopStates state,
      YunSource63.measure current ≤ width := by
  intro current present
  rw [loopStates] at present
  split at present
  · cases present
  · rename_i active
    simp only [List.mem_cons] at present
    rcases present with head | tail
    · subst current
      exact bounded
    · have nextBound : YunSource63.measure (YunSource63.step state) ≤ width :=
        (Nat.le_of_lt (YunSource63.step_measure_strict state active)).trans bounded
      exact loop_states_width (YunSource63.step state) width nextBound current tail
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

/-- All active Yun states across recursively rooted square-free layers. -/
def runStates (input : Input) : List YunSource63.State :=
  let initial := YunSource63.initial input.value input.nonempty input.monic
  if remaining input = [1] then loopStates initial
  else loopStates initial ++ runStates (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_states_length (input : Input) :
    (runStates input).length = (run input).rounds := by
  rw [runStates, run]
  simp only [remaining_check, dite_true]
  split
  · simp only [loop_states_length]
    rfl
  · have later := run_states_length (rootInput input)
    simp only [List.length_append, loop_states_length, later]
    rfl
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem run_states_width (input : Input) (width : Nat)
    (bounded : (denote input.value).natDegree + 2 ≤ width) :
    ∀ current ∈ runStates input,
      YunSource63.measure current ≤ width := by
  intro current present
  let initial := YunSource63.initial input.value input.nonempty input.monic
  have initialMeasure := YunSource63.initial_measure
    input.value input.nonempty input.monic
  have initialBound : YunSource63.measure initial ≤ width := by
    dsimp [initial]
    rw [initialMeasure]
    exact bounded
  have rounds := loop_states_width initial width initialBound
  by_cases unit : remaining input = [1]
  · rw [runStates] at present
    simp only [unit, ite_true] at present
    exact rounds current present
  · rw [runStates] at present
    simp only [unit, ite_false, List.mem_append] at present
    rcases present with here | child
    · exact rounds current here
    · have childDegree := root_degree_strict input unit
      have childBound : (denote (rootInput input).value).natDegree + 2 ≤
          width := by omega
      exact run_states_width (rootInput input) width childBound current child
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem sum_charge_le (values : List YunSource63.State)
    (charge : YunSource63.State → Nat) (cap : Nat)
    (bounded : ∀ state ∈ values, charge state ≤ cap) :
    (values.map charge).sum ≤ cap * values.length := by
  induction values with
  | nil => simp
  | cons first rest ih =>
      have head := bounded first (by simp)
      have tailBound : ∀ state ∈ rest, charge state ≤ cap := by
        intro state present
        exact bounded state (by simp [present])
      have tail := ih tailBound
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      calc
        charge first + (rest.map charge).sum ≤
            cap + cap * rest.length := Nat.add_le_add head tail
        _ = cap * (rest.length + 1) := by ring

def totalDivisionCells (input : Input) : Nat :=
  ((runStates input).map divisionCells).sum

def totalDivisionMultiplications (input : Input) : Nat :=
  ((runStates input).map divisionMultiplications).sum

def totalDivisionInversions (input : Input) : Nat :=
  ((runStates input).map divisionInversions).sum

theorem total_division_cells_le (input : Input) :
    totalDivisionCells input ≤
      divisionCellCap ((denote input.value).natDegree + 2) *
        (2 * (denote input.value).natDegree) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_states_width input width le_rfl
  have charged : ∀ state ∈ runStates input,
      divisionCells state ≤ divisionCellCap width := by
    intro state member
    exact division_cells_le state width (allWidth state member)
  have rounds := run_round_bound input
  calc
    totalDivisionCells input ≤ divisionCellCap width *
        (runStates input).length := sum_charge_le _ _ _ charged
    _ = divisionCellCap width * (run input).rounds := by
      rw [run_states_length]
    _ ≤ divisionCellCap width * (2 * (denote input.value).natDegree) :=
      Nat.mul_le_mul_left _ rounds

theorem total_division_multiplications_le (input : Input) :
    totalDivisionMultiplications input ≤
      (2 * ((denote input.value).natDegree + 2) *
        ((denote input.value).natDegree + 4)) *
        (2 * (denote input.value).natDegree) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_states_width input width le_rfl
  have charged : ∀ state ∈ runStates input,
      divisionMultiplications state ≤ 2 * width * (width + 2) := by
    intro state member
    exact division_multiplications_le state width (allWidth state member)
  have rounds := run_round_bound input
  calc
    totalDivisionMultiplications input ≤
        (2 * width * (width + 2)) * (runStates input).length :=
      sum_charge_le _ _ _ charged
    _ = (2 * width * (width + 2)) * (run input).rounds := by
      rw [run_states_length]
    _ ≤ (2 * width * (width + 2)) *
        (2 * (denote input.value).natDegree) :=
      Nat.mul_le_mul_left _ rounds
    _ = _ := rfl

theorem total_division_inversions_le (input : Input) :
    totalDivisionInversions input ≤
      (4 * ((denote input.value).natDegree + 2)) *
        (2 * (denote input.value).natDegree) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_states_width input width le_rfl
  have charged : ∀ state ∈ runStates input,
      divisionInversions state ≤ 4 * width := by
    intro state member
    exact division_inversions_le state width (allWidth state member)
  have rounds := run_round_bound input
  calc
    totalDivisionInversions input ≤
        (4 * width) * (runStates input).length :=
      sum_charge_le _ _ _ charged
    _ = (4 * width) * (run input).rounds := by
      rw [run_states_length]
    _ ≤ (4 * width) * (2 * (denote input.value).natDegree) :=
      Nat.mul_le_mul_left _ rounds
    _ = _ := rfl

end Cryptopals.SquareFreeYunDivisionRunWork63
