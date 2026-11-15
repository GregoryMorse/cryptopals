import CollisionJouxPrefixes
import CollisionGeneratedSearch
import CollisionConstructionCosts
import Mathlib.Data.Nat.Size

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionCascadeController

open CollisionJouxController

variable {State Output : Type} [Fintype State] [DecidableEq State]
  [Fintype Output] [DecidableEq Output]

def digest (compress : Output → Block → Output) (initial : Output)
    (pad : Nat → List Block) (message : List Block) : Output :=
  Joux.iterate compress initial (message ++ pad message.length)

structure Report (State Output : Type) where
  construction : CollisionJouxController.Report State
  left : List Block
  right : List Block
  common : Output
  scoreWork : Nat

def scan (g : List Block → Output) (encode : Output → Nat)
    (construction : CollisionJouxController.Report State) :=
  CollisionGeneratedSearch.scan g encode (JouxFull.paths construction.pairs)

/-- Expand by one level, scan that level in native order, and stop at the
first G hit. Failed earlier scoring passes remain in scoreWork. -/
def loop (compress : State → Block → State) (encode : State → Nat)
    (domains : Nat → Byte) (g : List Block → Output) (gEncode : Output → Nat) :
    Nat → Nat → CollisionJouxController.Report State → Nat → Option (Report State Output)
  | 0, _, _, _ => none
  | fuel + 1, level, previous, work =>
      match CollisionJouxPrefixes.advance compress encode domains level previous with
      | none => none
      | some next =>
          let scored := scan g gEncode next
          let total := work + scored.calls * (next.pairs.length + 1)
          match scored.hit with
          | some (left, right, common) => some ⟨next, left, right, common, total⟩
          | none => loop compress encode domains g gEncode fuel (level + 1) next total

omit [DecidableEq State] [Fintype Output] [DecidableEq Output] in
def Correct (compress : State → Block → State) (initial : State)
    (g : List Block → Output) (report : Report State Output) : Prop :=
  Invariant compress initial report.construction.pairs.length report.construction ∧
  report.left ∈ JouxFull.paths report.construction.pairs ∧
  report.right ∈ JouxFull.paths report.construction.pairs ∧
  report.left.flatten ≠ report.right.flatten ∧
  g report.left = report.common ∧ g report.right = report.common ∧
  report.scoreWork ≤ CollisionConstructionCosts.cascadeScores report.construction.pairs.length

omit [Fintype State] [DecidableEq State] [Fintype Output] [DecidableEq Output] in
theorem scores_succ (levels : Nat) :
    CollisionConstructionCosts.cascadeScores (levels + 1) =
      CollisionConstructionCosts.cascadeScores levels + 2 ^ (levels + 1) * (levels + 2) := by
  simp [CollisionConstructionCosts.cascadeScores, List.range_succ, List.map_append]

theorem loop_total (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (domains : Nat → Byte)
    (g : List Block → Output) (gEncode : Output → Nat) (gInjective : Function.Injective gEncode)
    (initial : State) (fuel level : Nat) (previous : CollisionJouxController.Report State)
    (work : Nat) (valid : Invariant compress initial level previous)
    (paid : work ≤ CollisionConstructionCosts.cascadeScores level)
    (positive : 0 < fuel) (enough : Fintype.card Output < 2 ^ (level + fuel))
    (fits : Fintype.card State < 256 ^ 15) :
    ∃ report, loop compress encode domains g gEncode fuel level previous work = some report ∧
      Correct compress initial g report ∧ level < report.construction.pairs.length ∧
      report.construction.pairs.length ≤ level + fuel := by
  induction fuel generalizing level previous work with
  | zero => omega
  | succ fuel ih =>
      obtain ⟨next, advanced, nextValid, _⟩ :=
        CollisionJouxPrefixes.advance_total compress encode injective domains initial level previous valid fits
      have nextCount := nextValid.1
      have nextDistinct := generated_messages_distinct compress initial (level + 1) next nextValid
      have scans := CollisionGeneratedSearch.scan_bound g gEncode gInjective
        (JouxFull.paths next.pairs) nextDistinct
      change (scan g gEncode next).calls ≤ _ at scans
      rw [JouxFull.paths_count, nextCount] at scans
      have charged : work + (scan g gEncode next).calls * (next.pairs.length + 1) ≤
          CollisionConstructionCosts.cascadeScores (level + 1) := by
        rw [nextCount, scores_succ]
        exact Nat.add_le_add paid (Nat.mul_le_mul_right (level + 1 + 1) scans)
      cases hit : (scan g gEncode next).hit with
      | some triple =>
          rcases triple with ⟨left, right, common⟩
          obtain ⟨different, leftIn, rightIn, leftOutput, rightOutput⟩ :=
            CollisionGeneratedSearch.scan_sound g gEncode gInjective
              (JouxFull.paths next.pairs) nextDistinct left right common hit
          have widths := nextValid.2.2.1
          have byteDifferent : left.flatten ≠ right.flatten := by
            intro same
            apply different
            exact CollisionByteMessages.flatten_injective 16 (by decide) left right
              (CollisionByteMessages.paths_uniform_width next.pairs
                (fun pair member => (widths pair member).2) left leftIn)
              (CollisionByteMessages.paths_uniform_width next.pairs
                (fun pair member => (widths pair member).2) right rightIn) same
          refine ⟨⟨next, left, right, common,
            work + (scan g gEncode next).calls * (next.pairs.length + 1)⟩, ?_, ?_, ?_, ?_⟩
          · simp only [loop, advanced, hit]
          · exact ⟨nextCount ▸ nextValid, leftIn, rightIn, byteDifferent,
              leftOutput, rightOutput, nextCount ▸ charged⟩
          · simpa only using (nextCount ▸ Nat.lt_succ_self level)
          · dsimp
            omega
      | none =>
          by_cases last : fuel = 0
          · subst fuel
            have finalEnough : Fintype.card Output < (JouxFull.paths next.pairs).length := by
              simpa only [JouxFull.paths_count, nextCount] using enough
            obtain ⟨triple, found⟩ := CollisionGeneratedSearch.scan_total g gEncode gInjective
              (JouxFull.paths next.pairs) nextDistinct finalEnough
            change (scan g gEncode next).hit = some triple at found
            rw [hit] at found
            cases found
          · have remaining : 0 < fuel := by omega
            have laterEnough : Fintype.card Output < 2 ^ (level + 1 + fuel) := by
              have reorder : level + 1 + fuel = level + (fuel + 1) := by omega
              rw [reorder]
              exact enough
            obtain ⟨report, returned, correct, lower, upper⟩ :=
              ih (level + 1) next _ nextValid charged remaining laterEnough
            refine ⟨report, ?_, correct, by omega, by omega⟩
            simpa only [loop, advanced, hit] using returned

def run (compress : State → Block → State) (encode : State → Nat)
    (domains : Nat → Byte) (initial : State) (g : List Block → Output) (gEncode : Output → Nat) :=
  loop compress encode domains g gEncode (Nat.size (Fintype.card Output)) 0 ⟨[], initial, 0⟩ 0

theorem run_total (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (domains : Nat → Byte) (initial : State)
    (g : List Block → Output) (gEncode : Output → Nat) (gInjective : Function.Injective gEncode)
    (outputExists : Nonempty Output) (fits : Fintype.card State < 256 ^ 15) :
    ∃ report, run compress encode domains initial g gEncode = some report ∧
      Correct compress initial g report ∧ 0 < report.construction.pairs.length ∧
      report.construction.pairs.length ≤ Nat.size (Fintype.card Output) := by
  have positiveCard : 0 < Fintype.card Output := Fintype.card_pos_iff.mpr outputExists
  have positiveFuel := Nat.size_pos.mpr positiveCard
  have empty : Invariant compress initial 0 (⟨[], initial, 0⟩ : CollisionJouxController.Report State) := by
    simp [Invariant, JouxFull.validPairs, JouxFull.finalState]
  simpa only [run, Nat.zero_add] using loop_total compress encode injective domains g gEncode gInjective
    initial (Nat.size (Fintype.card Output)) 0 ⟨[], initial, 0⟩ 0 empty (by simp [CollisionConstructionCosts.cascadeScores])
    positiveFuel (by simpa using Nat.lt_size_self (Fintype.card Output)) fits

omit [DecidableEq State] [Fintype Output] [DecidableEq Output] in
theorem returned_combined_collision (compress : State → Block → State)
    (pad : Nat → List Block) (initial : State) (g : List Block → Output)
    (report : Report State Output) (correct : Correct compress initial g report) :
    report.left.flatten ≠ report.right.flatten ∧
    (Joux.iterate compress initial (report.left ++ pad report.left.length), g report.left) =
      (Joux.iterate compress initial (report.right ++ pad report.right.length), g report.right) := by
  rcases correct with ⟨valid, leftIn, rightIn, different, leftOutput, rightOutput, _⟩
  exact ⟨different, Prod.ext (generated_padded_collision compress pad initial _
    report.construction valid report.left report.right leftIn rightIn) (leftOutput.trans rightOutput.symm)⟩

omit [DecidableEq State] [Fintype Output] [DecidableEq Output] in
theorem complete_program_work (compress : State → Block → State) (initial : State)
    (g : List Block → Output) (report : Report State Output)
    (correct : Correct compress initial g report) :
    report.construction.calls + report.scoreWork +
        (2 ^ report.construction.pairs.length + 5) * (report.construction.pairs.length + 1) ≤
      CollisionConstructionCosts.cascadeProgramCap report.construction.pairs.length (Fintype.card State) := by
  exact Nat.add_le_add_right (Nat.add_le_add correct.1.2.2.2.2 correct.2.2.2.2.2.2) _

omit [Fintype State] [DecidableEq State] [Fintype Output] [DecidableEq Output] in
theorem single_padding_digest_work (pad : Nat → List Block) (levels : Nat) (message : List Block)
    (messageLength : message.length = levels) (onePadding : (pad levels).length = 1) :
    (message ++ pad message.length).length = levels + 1 := by
  simp only [List.length_append, messageLength, onePadding]

end Cryptopals.CollisionCascadeController
