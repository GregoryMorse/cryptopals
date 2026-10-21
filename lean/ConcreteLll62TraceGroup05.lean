import ConcreteLll62TraceGroup04
import ConcreteLll62TraceStage50
import ConcreteLll62TraceStage51
import ConcreteLll62TraceStage52
import ConcreteLll62TraceStage53
import ConcreteLll62TraceStage54
import ConcreteLll62TraceStage55
import ConcreteLll62TraceStage56
import ConcreteLll62TraceStage57
import ConcreteLll62TraceStage58
import ConcreteLll62TraceStage59

/-! Composition of checked Challenge 62 LLL stages 50 through 59. -/
namespace Cryptopals.ConcreteLll62TraceGroup05

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup04.allSteps ++
    ConcreteLll62TraceStage50.steps ++
    ConcreteLll62TraceStage51.steps ++
    ConcreteLll62TraceStage52.steps ++
    ConcreteLll62TraceStage53.steps ++
    ConcreteLll62TraceStage54.steps ++
    ConcreteLll62TraceStage55.steps ++
    ConcreteLll62TraceStage56.steps ++
    ConcreteLll62TraceStage57.steps ++
    ConcreteLll62TraceStage58.steps ++
    ConcreteLll62TraceStage59.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage59.expected := by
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
  rw [ConcreteLll62TraceGroup04.correct]
  have link0 : ConcreteLll62TraceStage49.expected = ConcreteLll62TraceStage50.input := by rfl
  rw [link0, ConcreteLll62TraceStage50.stage_correct]
  have link1 : ConcreteLll62TraceStage50.expected = ConcreteLll62TraceStage51.input := by rfl
  rw [link1, ConcreteLll62TraceStage51.stage_correct]
  have link2 : ConcreteLll62TraceStage51.expected = ConcreteLll62TraceStage52.input := by rfl
  rw [link2, ConcreteLll62TraceStage52.stage_correct]
  have link3 : ConcreteLll62TraceStage52.expected = ConcreteLll62TraceStage53.input := by rfl
  rw [link3, ConcreteLll62TraceStage53.stage_correct]
  have link4 : ConcreteLll62TraceStage53.expected = ConcreteLll62TraceStage54.input := by rfl
  rw [link4, ConcreteLll62TraceStage54.stage_correct]
  have link5 : ConcreteLll62TraceStage54.expected = ConcreteLll62TraceStage55.input := by rfl
  rw [link5, ConcreteLll62TraceStage55.stage_correct]
  have link6 : ConcreteLll62TraceStage55.expected = ConcreteLll62TraceStage56.input := by rfl
  rw [link6, ConcreteLll62TraceStage56.stage_correct]
  have link7 : ConcreteLll62TraceStage56.expected = ConcreteLll62TraceStage57.input := by rfl
  rw [link7, ConcreteLll62TraceStage57.stage_correct]
  have link8 : ConcreteLll62TraceStage57.expected = ConcreteLll62TraceStage58.input := by rfl
  rw [link8, ConcreteLll62TraceStage58.stage_correct]
  have link9 : ConcreteLll62TraceStage58.expected = ConcreteLll62TraceStage59.input := by rfl
  rw [link9, ConcreteLll62TraceStage59.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup04.allSteps_valid,
    ConcreteLll62TraceStage50.steps_valid,
    ConcreteLll62TraceStage51.steps_valid,
    ConcreteLll62TraceStage52.steps_valid,
    ConcreteLll62TraceStage53.steps_valid,
    ConcreteLll62TraceStage54.steps_valid,
    ConcreteLll62TraceStage55.steps_valid,
    ConcreteLll62TraceStage56.steps_valid,
    ConcreteLll62TraceStage57.steps_valid,
    ConcreteLll62TraceStage58.steps_valid,
    ConcreteLll62TraceStage59.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup05
