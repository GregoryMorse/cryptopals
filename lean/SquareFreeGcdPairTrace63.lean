import SquareFreeGcdCellRunWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeGcdPairTrace63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open SquareFreeSource63 SquareFreeGcdCallWork63
open SquareFreeYunGcdCellWork63 SquareFreeGcdCellRunWork63

abbrev Pair := List GF128Bit.Word × List GF128Bit.Word

/-- One shared-step GCD and one emitted-layer GCD at every active round. -/
def loopPairs (state : YunSource63.State) : List Pair :=
  if _unit : state.algebra.remaining = [1] then []
  else
    let pair := (state.algebra.remaining, state.algebra.repeated)
    pair :: pair :: loopPairs (YunSource63.step state)
  termination_by YunSource63.measure state
  decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_pairs_length (state : YunSource63.State) :
    (loopPairs state).length = (loopWithGcdCalls state).2 := by
  rw [loopPairs, loopWithGcdCalls]
  split
  · rfl
  · have later := loop_pairs_length (YunSource63.step state)
    dsimp only []
    simp only [List.length_cons]
    omega
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

theorem loop_pairs_width (state : YunSource63.State) (width : Nat)
    (bounded : YunSource63.measure state ≤ width) :
    ∀ pair ∈ loopPairs state,
      pair.1.length ≤ width ∧ pair.2.length ≤ width := by
  intro pair present
  rw [loopPairs] at present
  split at present
  · cases present
  · rename_i active
    simp only [List.mem_cons] at present
    rcases present with head | head | tail
    · subst pair
      exact ⟨(remaining_length_le_measure state).trans bounded,
        (repeated_length_le_measure state).trans bounded⟩
    · subst pair
      exact ⟨(remaining_length_le_measure state).trans bounded,
        (repeated_length_le_measure state).trans bounded⟩
    · have nextBound : YunSource63.measure (YunSource63.step state) ≤ width :=
        (Nat.le_of_lt (YunSource63.step_measure_strict state active)).trans bounded
      exact loop_pairs_width (YunSource63.step state) width nextBound pair tail
termination_by YunSource63.measure state
decreasing_by exact YunSource63.step_measure_strict state (by assumption)

/-- The initial repeated-part GCD, the Yun rounds, and each recursively
    rooted square-free layer, in executable source order. -/
def runPairs (input : Input) : List Pair :=
  let first := (input.value, derivativeWords input.value)
  let initial := YunSource63.initial input.value input.nonempty input.monic
  if remaining input = [1] then first :: loopPairs initial
  else first :: (loopPairs initial ++ runPairs (rootInput input))
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_pairs_length (input : Input) :
    (runPairs input).length = runGcdCalls input := by
  rw [runPairs, runGcdCalls]
  split
  · simp only [List.length_cons, loop_pairs_length]
    omega
  · have later := run_pairs_length (rootInput input)
    simp only [List.length_cons, List.length_append, loop_pairs_length]
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

theorem run_pairs_width (input : Input) (width : Nat)
    (bounded : (denote input.value).natDegree + 2 ≤ width) :
    ∀ pair ∈ runPairs input,
      pair.1.length ≤ width ∧ pair.2.length ≤ width := by
  intro pair present
  have inputWidth := input_width_eq_degree input
  have firstBound : input.value.length ≤ width := by omega
  have derivativeBound : (derivativeWords input.value).length ≤ width :=
    (derivative_length_le_input input.value).trans firstBound
  let initial := YunSource63.initial input.value input.nonempty input.monic
  have initialMeasure := YunSource63.initial_measure
    input.value input.nonempty input.monic
  have initialBound : YunSource63.measure initial ≤ width := by
    dsimp [initial]
    rw [initialMeasure]
    exact bounded
  have rounds := loop_pairs_width initial width initialBound
  by_cases unit : remaining input = [1]
  · rw [runPairs] at present
    simp only [unit, ite_true, List.mem_cons] at present
    rcases present with head | tail
    · subst pair
      exact ⟨firstBound, derivativeBound⟩
    · exact rounds pair tail
  · rw [runPairs] at present
    simp only [unit, ite_false, List.mem_cons,
      List.mem_append] at present
    rcases present with head | roundsMember | childMember
    · subst pair
      exact ⟨firstBound, derivativeBound⟩
    · exact rounds pair roundsMember
    · have childDegree := root_degree_strict input unit
      have childBound : (denote (rootInput input).value).natDegree + 2 ≤
          width := by omega
      exact run_pairs_width (rootInput input) width childBound pair childMember
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

end Cryptopals.SquareFreeGcdPairTrace63
