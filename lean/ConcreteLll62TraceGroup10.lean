import ConcreteLll62TraceGroup09
import ConcreteLll62TraceStage100
import ConcreteLll62TraceStage101
import ConcreteLll62TraceStage102
import ConcreteLll62TraceStage103
import ConcreteLll62TraceStage104
import ConcreteLll62TraceStage105
import ConcreteLll62TraceStage106
import ConcreteLll62TraceStage107
import ConcreteLll62TraceStage108
import ConcreteLll62TraceStage109

/-! Composition of checked Challenge 62 LLL stages 100 through 109. -/
namespace Cryptopals.ConcreteLll62TraceGroup10

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup09.allSteps ++
    ConcreteLll62TraceStage100.steps ++
    ConcreteLll62TraceStage101.steps ++
    ConcreteLll62TraceStage102.steps ++
    ConcreteLll62TraceStage103.steps ++
    ConcreteLll62TraceStage104.steps ++
    ConcreteLll62TraceStage105.steps ++
    ConcreteLll62TraceStage106.steps ++
    ConcreteLll62TraceStage107.steps ++
    ConcreteLll62TraceStage108.steps ++
    ConcreteLll62TraceStage109.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage109.expected := by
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
  rw [ConcreteLll62TraceGroup09.correct]
  have link0 : ConcreteLll62TraceStage99.expected = ConcreteLll62TraceStage100.input := by rfl
  rw [link0, ConcreteLll62TraceStage100.stage_correct]
  have link1 : ConcreteLll62TraceStage100.expected = ConcreteLll62TraceStage101.input := by rfl
  rw [link1, ConcreteLll62TraceStage101.stage_correct]
  have link2 : ConcreteLll62TraceStage101.expected = ConcreteLll62TraceStage102.input := by rfl
  rw [link2, ConcreteLll62TraceStage102.stage_correct]
  have link3 : ConcreteLll62TraceStage102.expected = ConcreteLll62TraceStage103.input := by rfl
  rw [link3, ConcreteLll62TraceStage103.stage_correct]
  have link4 : ConcreteLll62TraceStage103.expected = ConcreteLll62TraceStage104.input := by rfl
  rw [link4, ConcreteLll62TraceStage104.stage_correct]
  have link5 : ConcreteLll62TraceStage104.expected = ConcreteLll62TraceStage105.input := by rfl
  rw [link5, ConcreteLll62TraceStage105.stage_correct]
  have link6 : ConcreteLll62TraceStage105.expected = ConcreteLll62TraceStage106.input := by rfl
  rw [link6, ConcreteLll62TraceStage106.stage_correct]
  have link7 : ConcreteLll62TraceStage106.expected = ConcreteLll62TraceStage107.input := by rfl
  rw [link7, ConcreteLll62TraceStage107.stage_correct]
  have link8 : ConcreteLll62TraceStage107.expected = ConcreteLll62TraceStage108.input := by rfl
  rw [link8, ConcreteLll62TraceStage108.stage_correct]
  have link9 : ConcreteLll62TraceStage108.expected = ConcreteLll62TraceStage109.input := by rfl
  rw [link9, ConcreteLll62TraceStage109.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup09.allSteps_valid,
    ConcreteLll62TraceStage100.steps_valid,
    ConcreteLll62TraceStage101.steps_valid,
    ConcreteLll62TraceStage102.steps_valid,
    ConcreteLll62TraceStage103.steps_valid,
    ConcreteLll62TraceStage104.steps_valid,
    ConcreteLll62TraceStage105.steps_valid,
    ConcreteLll62TraceStage106.steps_valid,
    ConcreteLll62TraceStage107.steps_valid,
    ConcreteLll62TraceStage108.steps_valid,
    ConcreteLll62TraceStage109.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup10
