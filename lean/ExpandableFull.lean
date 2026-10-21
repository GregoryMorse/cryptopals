import Solution7_53

set_option autoImplicit false

namespace Cryptopals.ExpandableFull

open Cryptopals.Joux

variable {State Block : Type}

def selected : List (List Block × List Block) → List Bool → List Block
  | [], _ => []
  | _, [] => []
  | (short, long) :: rest, choice :: choices =>
      (if choice then long else short) ++ selected rest choices

def validStages (compress : State → Block → State) :
    State → List (List Block × List Block) → Prop
  | _, [] => True
  | state, (short, long) :: rest =>
      iterate compress state short = iterate compress state long ∧
        validStages compress (iterate compress state short) rest

def finalState (compress : State → Block → State) (state : State) :
    List (List Block × List Block) → State
  | [] => state
  | (short, _) :: rest =>
      finalState compress (iterate compress state short) rest

def wellSized : List (List Block × List Block) → Prop
  | [] => True
  | (short, long) :: rest =>
      short.length = 1 ∧ long.length = 1 + 2 ^ rest.length ∧ wellSized rest

/-- Every block length from k through k+2^k-1 occurs among the choices. -/
theorem every_length (stages : List (List Block × List Block))
    (sized : wellSized stages) (wanted : Nat)
    (inside : stages.length ≤ wanted ∧ wanted < stages.length + 2 ^ stages.length) :
    ∃ choices : List Bool,
      choices.length = stages.length ∧ (selected stages choices).length = wanted := by
  induction stages generalizing wanted with
  | nil =>
      have zero : wanted = 0 := by simpa using inside
      refine ⟨[], rfl, ?_⟩
      simp [selected, zero]
  | cons stage rest ih =>
      cases stage with
      | mk short long =>
          obtain ⟨shortLength, longLength, restSized⟩ := sized
          have powStep : 2 ^ (rest.length + 1) = 2 * 2 ^ rest.length := by
            simp [Nat.pow_succ]
            omega
          simp only [List.length_cons] at inside
          rw [powStep] at inside
          by_cases lower : wanted < rest.length + 1 + 2 ^ rest.length
          · have restInside :
                rest.length ≤ wanted - 1 ∧
                  wanted - 1 < rest.length + 2 ^ rest.length := by omega
            obtain ⟨choices, aligned, length⟩ := ih restSized (wanted - 1) restInside
            refine ⟨false :: choices, by simp [aligned], ?_⟩
            simp only [selected, List.length_append]
            simp [shortLength, length]
            omega
          · have restInside :
                rest.length ≤ wanted - 1 - 2 ^ rest.length ∧
                  wanted - 1 - 2 ^ rest.length < rest.length + 2 ^ rest.length := by
              omega
            obtain ⟨choices, aligned, length⟩ :=
              ih restSized (wanted - 1 - 2 ^ rest.length) restInside
            refine ⟨true :: choices, by simp [aligned], ?_⟩
            simp only [selected, List.length_append]
            simp [longLength, length]
            omega

/-- Every short/long choice sequence reaches the same chaining state. -/
theorem selected_reaches (compress : State → Block → State)
    (state : State) (stages : List (List Block × List Block))
    (choices : List Bool) (valid : validStages compress state stages)
    (aligned : choices.length = stages.length) :
    iterate compress state (selected stages choices) =
      finalState compress state stages := by
  induction stages generalizing state choices with
  | nil => simp [selected, iterate, finalState]
  | cons stage rest ih =>
      cases stage with
      | mk short long =>
          cases choices with
          | nil => simp at aligned
          | cons choice choices =>
              obtain ⟨same, restValid⟩ := valid
              have restAligned : choices.length = rest.length := by
                simpa using aligned
              simp only [selected, iterate_append, finalState]
              cases choice
              · exact ih (iterate compress state short) choices restValid restAligned
              · change iterate compress (iterate compress state long) (selected rest choices) =
                  finalState compress (iterate compress state short) rest
                rw [← same]
                exact ih (iterate compress state short) choices restValid restAligned

/-- The bridge and suffix copy the target's state; equal length makes the
    length-strengthening padding identical. -/
theorem equal_length_second_preimage
    (compress : State → Block → State) (pad : Nat → List Block)
    (initial expandableState : State)
    (selectedPrefix targetPrefix suffix : List Block) (bridge : Block)
    (selectedState : iterate compress initial selectedPrefix = expandableState)
    (bridgeHit : compress expandableState bridge =
      iterate compress initial targetPrefix)
    (sameLength : (selectedPrefix ++ [bridge] ++ suffix).length =
      (targetPrefix ++ suffix).length) :
    iterate compress initial
      ((selectedPrefix ++ [bridge] ++ suffix) ++
        pad (selectedPrefix ++ [bridge] ++ suffix).length) =
    iterate compress initial
      ((targetPrefix ++ suffix) ++ pad (targetPrefix ++ suffix).length) := by
  have samePreSuffix :
      iterate compress initial (selectedPrefix ++ [bridge]) =
        iterate compress initial targetPrefix := by
    rw [iterate_append]
    change compress (iterate compress initial selectedPrefix) bridge =
      iterate compress initial targetPrefix
    rw [selectedState]
    exact bridgeHit
  have sameMessageState :
      iterate compress initial (selectedPrefix ++ [bridge] ++ suffix) =
        iterate compress initial (targetPrefix ++ suffix) := by
    calc
      iterate compress initial ((selectedPrefix ++ [bridge]) ++ suffix) =
          iterate compress (iterate compress initial (selectedPrefix ++ [bridge])) suffix :=
            iterate_append compress initial (selectedPrefix ++ [bridge]) suffix
      _ = iterate compress (iterate compress initial targetPrefix) suffix := by
        rw [samePreSuffix]
      _ = iterate compress initial (targetPrefix ++ suffix) :=
        (iterate_append compress initial targetPrefix suffix).symm
  calc
    iterate compress initial
        ((selectedPrefix ++ [bridge] ++ suffix) ++
          pad (selectedPrefix ++ [bridge] ++ suffix).length) =
      iterate compress (iterate compress initial (selectedPrefix ++ [bridge] ++ suffix))
        (pad (selectedPrefix ++ [bridge] ++ suffix).length) :=
          iterate_append compress initial (selectedPrefix ++ [bridge] ++ suffix) _
    _ = iterate compress (iterate compress initial (targetPrefix ++ suffix))
        (pad (targetPrefix ++ suffix).length) := by rw [sameMessageState, sameLength]
    _ = iterate compress initial
        ((targetPrefix ++ suffix) ++ pad (targetPrefix ++ suffix).length) :=
          (iterate_append compress initial (targetPrefix ++ suffix) _).symm

/-- The index convention in the implementation: a bridge to state i needs
    i-1 expandable blocks, then one bridge block before the target suffix. -/
theorem bridge_index_length (prefixLength bridgeIndex targetLength : Nat)
    (bridgeBound : bridgeIndex ≤ targetLength)
    (prefixIsIndex : prefixLength + 1 = bridgeIndex) :
    prefixLength + 1 + (targetLength - bridgeIndex) = targetLength := by
  omega

end Cryptopals.ExpandableFull
