import SquareFreeCandidateListWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeEmissionWork63

open GF128WordPolynomial SquareFreeSource63
open SquareFreeCandidateListWork63

/-- The source emits at most one new factor entry per active Yun round. -/
def emittedWithCells (state : YunSource63.State) :
    List YunSource63.Entry × Nat :=
  let layer := GF128WordSquareFree.yunLayer state.algebra
  if layer = [1] then ([], 0)
  else ([(layer, state.algebra.multiplicity)], 1)

theorem emitted_with_cells_result (state : YunSource63.State) :
    (emittedWithCells state).1 = YunSource63.emitted state := by
  simp only [emittedWithCells, YunSource63.emitted]
  split <;> rfl

theorem emitted_with_cells_length (state : YunSource63.State) :
    (emittedWithCells state).1.length = (emittedWithCells state).2 := by
  simp only [emittedWithCells]
  split <;> rfl

theorem emitted_with_cells_le (state : YunSource63.State) :
    (emittedWithCells state).2 ≤ 1 := by
  simp only [emittedWithCells]
  split <;> omega

/-- Instrument the emitted singleton construction and its source append.
    The append charge is proved exact by `append_with_cells_count`. -/
def loopWithEmissionCells (state : YunSource63.State) :
    YunSource63.Result × Nat := by
  if unit : state.algebra.remaining = [1] then
    exact (⟨[], state, 0⟩, 0)
  else
    let tail := loopWithEmissionCells (YunSource63.step state)
    let emission := emittedWithCells state
    let appended := appendWithCells emission.1 tail.1.entries
    exact (⟨appended.1, tail.1.finalState, tail.1.rounds + 1⟩,
      emission.2 + appended.2 + tail.2)
  termination_by YunSource63.measure state
  decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_with_emission_cells_result (state : YunSource63.State) :
    (loopWithEmissionCells state).1 = YunSource63.loop state := by
  rw [loopWithEmissionCells, YunSource63.loop]
  split
  · rfl
  · have later := loop_with_emission_cells_result (YunSource63.step state)
    dsimp only []
    rw [append_with_cells_result, emitted_with_cells_result, later]
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_with_emission_cells_le (state : YunSource63.State) :
    (loopWithEmissionCells state).2 ≤
      3 * (loopWithEmissionCells state).1.rounds := by
  rw [loopWithEmissionCells]
  split
  · simp
  · have later := loop_with_emission_cells_le (YunSource63.step state)
    have appended := append_with_cells_count
      (emittedWithCells state).1
      (loopWithEmissionCells (YunSource63.step state)).1.entries
    have length := emitted_with_cells_length state
    have one := emitted_with_cells_le state
    dsimp only [] at *
    omega
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

/-- Sum the source emission and append work across all recursive root layers. -/
def runEmissionCells (input : Input) : Nat :=
  let initial := YunSource63.initial input.value input.nonempty input.monic
  if remaining input = [1] then (loopWithEmissionCells initial).2
  else (loopWithEmissionCells initial).2 +
    runEmissionCells (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_emission_cells_le_rounds (input : Input) :
    runEmissionCells input ≤ 3 * (run input).rounds := by
  rw [runEmissionCells, run]
  simp only [remaining_check, dite_true]
  split
  · have current := loop_with_emission_cells_le
      (YunSource63.initial input.value input.nonempty input.monic)
    rw [loop_with_emission_cells_result] at current
    exact current
  · have current := loop_with_emission_cells_le
      (YunSource63.initial input.value input.nonempty input.monic)
    rw [loop_with_emission_cells_result] at current
    have later := run_emission_cells_le_rounds (rootInput input)
    change (loopWithEmissionCells
      (YunSource63.initial input.value input.nonempty input.monic)).2 ≤
        3 * (extraction input).rounds at current
    change (loopWithEmissionCells
      (YunSource63.initial input.value input.nonempty input.monic)).2 +
        runEmissionCells (rootInput input) ≤
      3 * ((extraction input).rounds +
        (run (rootInput input)).rounds)
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem run_emission_cells_le_degree (input : Input) :
    runEmissionCells input ≤ 6 * (denote input.value).natDegree := by
  have cells := run_emission_cells_le_rounds input
  have rounds := run_round_bound input
  omega

end Cryptopals.SquareFreeEmissionWork63
