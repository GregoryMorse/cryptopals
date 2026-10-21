import ConcreteLll62TraceGroup10
import ConcreteLll62TraceStage110
import ConcreteLll62TraceStage111
import ConcreteLll62TraceStage112
import ConcreteLll62TraceStage113
import ConcreteLll62TraceStage114
import ConcreteLll62TraceStage115
import ConcreteLll62TraceStage116
import ConcreteLll62TraceStage117
import ConcreteLll62TraceStage118
import ConcreteLll62TraceStage119

/-! Composition of checked Challenge 62 LLL stages 110 through 119. -/
namespace Cryptopals.ConcreteLll62TraceGroup11

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup10.allSteps ++
    ConcreteLll62TraceStage110.steps ++
    ConcreteLll62TraceStage111.steps ++
    ConcreteLll62TraceStage112.steps ++
    ConcreteLll62TraceStage113.steps ++
    ConcreteLll62TraceStage114.steps ++
    ConcreteLll62TraceStage115.steps ++
    ConcreteLll62TraceStage116.steps ++
    ConcreteLll62TraceStage117.steps ++
    ConcreteLll62TraceStage118.steps ++
    ConcreteLll62TraceStage119.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage119.expected := by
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
  rw [ConcreteLll62TraceGroup10.correct]
  have link0 : ConcreteLll62TraceStage109.expected = ConcreteLll62TraceStage110.input := by rfl
  rw [link0, ConcreteLll62TraceStage110.stage_correct]
  have link1 : ConcreteLll62TraceStage110.expected = ConcreteLll62TraceStage111.input := by rfl
  rw [link1, ConcreteLll62TraceStage111.stage_correct]
  have link2 : ConcreteLll62TraceStage111.expected = ConcreteLll62TraceStage112.input := by rfl
  rw [link2, ConcreteLll62TraceStage112.stage_correct]
  have link3 : ConcreteLll62TraceStage112.expected = ConcreteLll62TraceStage113.input := by rfl
  rw [link3, ConcreteLll62TraceStage113.stage_correct]
  have link4 : ConcreteLll62TraceStage113.expected = ConcreteLll62TraceStage114.input := by rfl
  rw [link4, ConcreteLll62TraceStage114.stage_correct]
  have link5 : ConcreteLll62TraceStage114.expected = ConcreteLll62TraceStage115.input := by rfl
  rw [link5, ConcreteLll62TraceStage115.stage_correct]
  have link6 : ConcreteLll62TraceStage115.expected = ConcreteLll62TraceStage116.input := by rfl
  rw [link6, ConcreteLll62TraceStage116.stage_correct]
  have link7 : ConcreteLll62TraceStage116.expected = ConcreteLll62TraceStage117.input := by rfl
  rw [link7, ConcreteLll62TraceStage117.stage_correct]
  have link8 : ConcreteLll62TraceStage117.expected = ConcreteLll62TraceStage118.input := by rfl
  rw [link8, ConcreteLll62TraceStage118.stage_correct]
  have link9 : ConcreteLll62TraceStage118.expected = ConcreteLll62TraceStage119.input := by rfl
  rw [link9, ConcreteLll62TraceStage119.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup10.allSteps_valid,
    ConcreteLll62TraceStage110.steps_valid,
    ConcreteLll62TraceStage111.steps_valid,
    ConcreteLll62TraceStage112.steps_valid,
    ConcreteLll62TraceStage113.steps_valid,
    ConcreteLll62TraceStage114.steps_valid,
    ConcreteLll62TraceStage115.steps_valid,
    ConcreteLll62TraceStage116.steps_valid,
    ConcreteLll62TraceStage117.steps_valid,
    ConcreteLll62TraceStage118.steps_valid,
    ConcreteLll62TraceStage119.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup11
