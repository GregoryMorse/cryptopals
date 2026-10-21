import ConcreteLll62TraceGroup05
import ConcreteLll62TraceStage60
import ConcreteLll62TraceStage61
import ConcreteLll62TraceStage62
import ConcreteLll62TraceStage63
import ConcreteLll62TraceStage64
import ConcreteLll62TraceStage65
import ConcreteLll62TraceStage66
import ConcreteLll62TraceStage67
import ConcreteLll62TraceStage68
import ConcreteLll62TraceStage69

/-! Composition of checked Challenge 62 LLL stages 60 through 69. -/
namespace Cryptopals.ConcreteLll62TraceGroup06

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup05.allSteps ++
    ConcreteLll62TraceStage60.steps ++
    ConcreteLll62TraceStage61.steps ++
    ConcreteLll62TraceStage62.steps ++
    ConcreteLll62TraceStage63.steps ++
    ConcreteLll62TraceStage64.steps ++
    ConcreteLll62TraceStage65.steps ++
    ConcreteLll62TraceStage66.steps ++
    ConcreteLll62TraceStage67.steps ++
    ConcreteLll62TraceStage68.steps ++
    ConcreteLll62TraceStage69.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage69.expected := by
  unfold allSteps
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [ConcreteLll62TraceGroup05.correct]
  have link0 : ConcreteLll62TraceStage59.expected = ConcreteLll62TraceStage60.input := by rfl
  rw [link0, ConcreteLll62TraceStage60.stage_correct]
  have link1 : ConcreteLll62TraceStage60.expected = ConcreteLll62TraceStage61.input := by rfl
  rw [link1, ConcreteLll62TraceStage61.stage_correct]
  have link2 : ConcreteLll62TraceStage61.expected = ConcreteLll62TraceStage62.input := by rfl
  rw [link2, ConcreteLll62TraceStage62.stage_correct]
  have link3 : ConcreteLll62TraceStage62.expected = ConcreteLll62TraceStage63.input := by rfl
  rw [link3, ConcreteLll62TraceStage63.stage_correct]
  have link4 : ConcreteLll62TraceStage63.expected = ConcreteLll62TraceStage64.input := by rfl
  rw [link4, ConcreteLll62TraceStage64.stage_correct]
  have link5 : ConcreteLll62TraceStage64.expected = ConcreteLll62TraceStage65.input := by rfl
  rw [link5, ConcreteLll62TraceStage65.stage_correct]
  have link6 : ConcreteLll62TraceStage65.expected = ConcreteLll62TraceStage66.input := by rfl
  rw [link6, ConcreteLll62TraceStage66.stage_correct]
  have link7 : ConcreteLll62TraceStage66.expected = ConcreteLll62TraceStage67.input := by rfl
  rw [link7, ConcreteLll62TraceStage67.stage_correct]
  have link8 : ConcreteLll62TraceStage67.expected = ConcreteLll62TraceStage68.input := by rfl
  rw [link8, ConcreteLll62TraceStage68.stage_correct]
  have link9 : ConcreteLll62TraceStage68.expected = ConcreteLll62TraceStage69.input := by rfl
  rw [link9, ConcreteLll62TraceStage69.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup05.allSteps_valid,
    ConcreteLll62TraceStage60.steps_valid,
    ConcreteLll62TraceStage61.steps_valid,
    ConcreteLll62TraceStage62.steps_valid,
    ConcreteLll62TraceStage63.steps_valid,
    ConcreteLll62TraceStage64.steps_valid,
    ConcreteLll62TraceStage65.steps_valid,
    ConcreteLll62TraceStage66.steps_valid,
    ConcreteLll62TraceStage67.steps_valid,
    ConcreteLll62TraceStage68.steps_valid,
    ConcreteLll62TraceStage69.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup06
