import ConcreteLll62TraceGroup08
import ConcreteLll62TraceStage90
import ConcreteLll62TraceStage91
import ConcreteLll62TraceStage92
import ConcreteLll62TraceStage93
import ConcreteLll62TraceStage94
import ConcreteLll62TraceStage95
import ConcreteLll62TraceStage96
import ConcreteLll62TraceStage97
import ConcreteLll62TraceStage98
import ConcreteLll62TraceStage99

/-! Composition of checked Challenge 62 LLL stages 90 through 99. -/
namespace Cryptopals.ConcreteLll62TraceGroup09

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup08.allSteps ++
    ConcreteLll62TraceStage90.steps ++
    ConcreteLll62TraceStage91.steps ++
    ConcreteLll62TraceStage92.steps ++
    ConcreteLll62TraceStage93.steps ++
    ConcreteLll62TraceStage94.steps ++
    ConcreteLll62TraceStage95.steps ++
    ConcreteLll62TraceStage96.steps ++
    ConcreteLll62TraceStage97.steps ++
    ConcreteLll62TraceStage98.steps ++
    ConcreteLll62TraceStage99.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage99.expected := by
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
  rw [ConcreteLll62TraceGroup08.correct]
  have link0 : ConcreteLll62TraceStage89.expected = ConcreteLll62TraceStage90.input := by rfl
  rw [link0, ConcreteLll62TraceStage90.stage_correct]
  have link1 : ConcreteLll62TraceStage90.expected = ConcreteLll62TraceStage91.input := by rfl
  rw [link1, ConcreteLll62TraceStage91.stage_correct]
  have link2 : ConcreteLll62TraceStage91.expected = ConcreteLll62TraceStage92.input := by rfl
  rw [link2, ConcreteLll62TraceStage92.stage_correct]
  have link3 : ConcreteLll62TraceStage92.expected = ConcreteLll62TraceStage93.input := by rfl
  rw [link3, ConcreteLll62TraceStage93.stage_correct]
  have link4 : ConcreteLll62TraceStage93.expected = ConcreteLll62TraceStage94.input := by rfl
  rw [link4, ConcreteLll62TraceStage94.stage_correct]
  have link5 : ConcreteLll62TraceStage94.expected = ConcreteLll62TraceStage95.input := by rfl
  rw [link5, ConcreteLll62TraceStage95.stage_correct]
  have link6 : ConcreteLll62TraceStage95.expected = ConcreteLll62TraceStage96.input := by rfl
  rw [link6, ConcreteLll62TraceStage96.stage_correct]
  have link7 : ConcreteLll62TraceStage96.expected = ConcreteLll62TraceStage97.input := by rfl
  rw [link7, ConcreteLll62TraceStage97.stage_correct]
  have link8 : ConcreteLll62TraceStage97.expected = ConcreteLll62TraceStage98.input := by rfl
  rw [link8, ConcreteLll62TraceStage98.stage_correct]
  have link9 : ConcreteLll62TraceStage98.expected = ConcreteLll62TraceStage99.input := by rfl
  rw [link9, ConcreteLll62TraceStage99.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup08.allSteps_valid,
    ConcreteLll62TraceStage90.steps_valid,
    ConcreteLll62TraceStage91.steps_valid,
    ConcreteLll62TraceStage92.steps_valid,
    ConcreteLll62TraceStage93.steps_valid,
    ConcreteLll62TraceStage94.steps_valid,
    ConcreteLll62TraceStage95.steps_valid,
    ConcreteLll62TraceStage96.steps_valid,
    ConcreteLll62TraceStage97.steps_valid,
    ConcreteLll62TraceStage98.steps_valid,
    ConcreteLll62TraceStage99.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup09
