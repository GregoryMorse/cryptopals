import SEAControllerCombinationLengths

set_option autoImplicit false

/-! The source's two-list balancing loop appends each observation to
the currently smaller candidate product. Its stored counts are exactly
the lengths of the eventual CRT combination arrays. -/
namespace Cryptopals.SEAControllerGroupPrecheck

open SEAControllerCombinationLengths
open SEAControllerCombinationList SEAControllerMatchScan

structure GroupState where
  left : List SEAControllerFallback.Observation
  right : List SEAControllerFallback.Observation
  leftCount : Nat
  rightCount : Nat

def initial : GroupState := ⟨[], [], 1, 1⟩

def step (state : GroupState)
    (observation : SEAControllerFallback.Observation) : GroupState :=
  if state.leftCount ≤ state.rightCount then
    { state with
      left := state.left ++ [observation]
      leftCount := state.leftCount * observation.candidates.length }
  else
    { state with
      right := state.right ++ [observation]
      rightCount := state.rightCount * observation.candidates.length }

def distribute (observations : List SEAControllerFallback.Observation) :
    GroupState := observations.foldl step initial

def Valid (state : GroupState) : Prop :=
  state.leftCount = candidateCount state.left ∧
    state.rightCount = candidateCount state.right

theorem candidateCount_append
    (group : List SEAControllerFallback.Observation)
    (observation : SEAControllerFallback.Observation) :
    candidateCount (group ++ [observation]) =
      candidateCount group * observation.candidates.length := by
  simp [candidateCount, List.foldl_append]

theorem initial_valid : Valid initial := by
  simp [Valid, initial, candidateCount]

theorem step_valid (state : GroupState)
    (observation : SEAControllerFallback.Observation)
    (valid : Valid state) : Valid (step state observation) := by
  rcases valid with ⟨leftValid, rightValid⟩
  by_cases smaller : state.leftCount ≤ state.rightCount
  · simp only [Valid, step, smaller, ite_true]
    exact ⟨by rw [candidateCount_append, leftValid], rightValid⟩
  · simp only [Valid, step, smaller, ite_false]
    exact ⟨leftValid, by rw [candidateCount_append, rightValid]⟩

theorem foldl_valid (observations : List SEAControllerFallback.Observation)
    (state : GroupState) (valid : Valid state) :
    Valid (observations.foldl step state) := by
  induction observations generalizing state with
  | nil => simpa using valid
  | cons observation rest ih =>
      exact ih (step state observation) (step_valid state observation valid)

theorem distribute_valid
    (observations : List SEAControllerFallback.Observation) :
    Valid (distribute observations) :=
  foldl_valid observations initial initial_valid

theorem source_precheck_exact
    (observations : List SEAControllerFallback.Observation)
    (inverse : Int → Int → Int)
    (trace modulus leftInverse rightInverse : Int) :
    let state := distribute observations
    state.leftCount + 2 * state.rightCount =
      (leftRepresentatives
        (combinations inverse state.left 1 [0]).2 trace modulus
        (combinations inverse state.right 1 [0]).1 leftInverse
        (combinations inverse state.left 1 [0]).1).length +
      (rightRepresentatives
        (combinations inverse state.right 1 [0]).2 trace modulus
        (combinations inverse state.left 1 [0]).1 rightInverse
        (combinations inverse state.right 1 [0]).1).length := by
  dsimp only
  obtain ⟨leftCount, rightCount⟩ := distribute_valid observations
  rw [leftCount, rightCount]
  exact source_precheck_eq_representative_lengths inverse
    (distribute observations).left (distribute observations).right
    trace modulus leftInverse rightInverse

/-- The Python/C# candidate-product rejection guard is exactly the
pure budgeted scan's initial list-length guard. -/
theorem source_precheck_rejects_iff_list_guard
    (observations : List SEAControllerFallback.Observation)
    (inverse : Int → Int → Int)
    (trace modulus leftInverse rightInverse : Int)
    (budget : Nat) :
    let state := distribute observations
    (state.leftCount + 2 * state.rightCount > budget) ↔
      (leftRepresentatives
        (combinations inverse state.left 1 [0]).2 trace modulus
        (combinations inverse state.right 1 [0]).1 leftInverse
        (combinations inverse state.left 1 [0]).1).length +
      (rightRepresentatives
        (combinations inverse state.right 1 [0]).2 trace modulus
        (combinations inverse state.left 1 [0]).1 rightInverse
        (combinations inverse state.right 1 [0]).1).length > budget := by
  dsimp only
  rw [source_precheck_exact observations inverse trace modulus
    leftInverse rightInverse]

end Cryptopals.SEAControllerGroupPrecheck
