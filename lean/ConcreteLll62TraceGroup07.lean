import ConcreteLll62TraceGroup06
import ConcreteLll62TraceStage70
import ConcreteLll62TraceStage71
import ConcreteLll62TraceStage72
import ConcreteLll62TraceStage73
import ConcreteLll62TraceStage74
import ConcreteLll62TraceStage75
import ConcreteLll62TraceStage76
import ConcreteLll62TraceStage77
import ConcreteLll62TraceStage78
import ConcreteLll62TraceStage79

/-! Composition of checked Challenge 62 LLL stages 70 through 79. -/
namespace Cryptopals.ConcreteLll62TraceGroup07

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup06.allSteps ++
    ConcreteLll62TraceStage70.steps ++
    ConcreteLll62TraceStage71.steps ++
    ConcreteLll62TraceStage72.steps ++
    ConcreteLll62TraceStage73.steps ++
    ConcreteLll62TraceStage74.steps ++
    ConcreteLll62TraceStage75.steps ++
    ConcreteLll62TraceStage76.steps ++
    ConcreteLll62TraceStage77.steps ++
    ConcreteLll62TraceStage78.steps ++
    ConcreteLll62TraceStage79.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage79.expected := by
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
  rw [ConcreteLll62TraceGroup06.correct]
  have link0 : ConcreteLll62TraceStage69.expected = ConcreteLll62TraceStage70.input := by rfl
  rw [link0, ConcreteLll62TraceStage70.stage_correct]
  have link1 : ConcreteLll62TraceStage70.expected = ConcreteLll62TraceStage71.input := by rfl
  rw [link1, ConcreteLll62TraceStage71.stage_correct]
  have link2 : ConcreteLll62TraceStage71.expected = ConcreteLll62TraceStage72.input := by rfl
  rw [link2, ConcreteLll62TraceStage72.stage_correct]
  have link3 : ConcreteLll62TraceStage72.expected = ConcreteLll62TraceStage73.input := by rfl
  rw [link3, ConcreteLll62TraceStage73.stage_correct]
  have link4 : ConcreteLll62TraceStage73.expected = ConcreteLll62TraceStage74.input := by rfl
  rw [link4, ConcreteLll62TraceStage74.stage_correct]
  have link5 : ConcreteLll62TraceStage74.expected = ConcreteLll62TraceStage75.input := by rfl
  rw [link5, ConcreteLll62TraceStage75.stage_correct]
  have link6 : ConcreteLll62TraceStage75.expected = ConcreteLll62TraceStage76.input := by rfl
  rw [link6, ConcreteLll62TraceStage76.stage_correct]
  have link7 : ConcreteLll62TraceStage76.expected = ConcreteLll62TraceStage77.input := by rfl
  rw [link7, ConcreteLll62TraceStage77.stage_correct]
  have link8 : ConcreteLll62TraceStage77.expected = ConcreteLll62TraceStage78.input := by rfl
  rw [link8, ConcreteLll62TraceStage78.stage_correct]
  have link9 : ConcreteLll62TraceStage78.expected = ConcreteLll62TraceStage79.input := by rfl
  rw [link9, ConcreteLll62TraceStage79.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup06.allSteps_valid,
    ConcreteLll62TraceStage70.steps_valid,
    ConcreteLll62TraceStage71.steps_valid,
    ConcreteLll62TraceStage72.steps_valid,
    ConcreteLll62TraceStage73.steps_valid,
    ConcreteLll62TraceStage74.steps_valid,
    ConcreteLll62TraceStage75.steps_valid,
    ConcreteLll62TraceStage76.steps_valid,
    ConcreteLll62TraceStage77.steps_valid,
    ConcreteLll62TraceStage78.steps_valid,
    ConcreteLll62TraceStage79.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup07
