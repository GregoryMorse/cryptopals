import ConcreteLll62TraceGroup07
import ConcreteLll62TraceStage80
import ConcreteLll62TraceStage81
import ConcreteLll62TraceStage82
import ConcreteLll62TraceStage83
import ConcreteLll62TraceStage84
import ConcreteLll62TraceStage85
import ConcreteLll62TraceStage86
import ConcreteLll62TraceStage87
import ConcreteLll62TraceStage88
import ConcreteLll62TraceStage89

/-! Composition of checked Challenge 62 LLL stages 80 through 89. -/
namespace Cryptopals.ConcreteLll62TraceGroup08

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup07.allSteps ++
    ConcreteLll62TraceStage80.steps ++
    ConcreteLll62TraceStage81.steps ++
    ConcreteLll62TraceStage82.steps ++
    ConcreteLll62TraceStage83.steps ++
    ConcreteLll62TraceStage84.steps ++
    ConcreteLll62TraceStage85.steps ++
    ConcreteLll62TraceStage86.steps ++
    ConcreteLll62TraceStage87.steps ++
    ConcreteLll62TraceStage88.steps ++
    ConcreteLll62TraceStage89.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage89.expected := by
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
  rw [ConcreteLll62TraceGroup07.correct]
  have link0 : ConcreteLll62TraceStage79.expected = ConcreteLll62TraceStage80.input := by rfl
  rw [link0, ConcreteLll62TraceStage80.stage_correct]
  have link1 : ConcreteLll62TraceStage80.expected = ConcreteLll62TraceStage81.input := by rfl
  rw [link1, ConcreteLll62TraceStage81.stage_correct]
  have link2 : ConcreteLll62TraceStage81.expected = ConcreteLll62TraceStage82.input := by rfl
  rw [link2, ConcreteLll62TraceStage82.stage_correct]
  have link3 : ConcreteLll62TraceStage82.expected = ConcreteLll62TraceStage83.input := by rfl
  rw [link3, ConcreteLll62TraceStage83.stage_correct]
  have link4 : ConcreteLll62TraceStage83.expected = ConcreteLll62TraceStage84.input := by rfl
  rw [link4, ConcreteLll62TraceStage84.stage_correct]
  have link5 : ConcreteLll62TraceStage84.expected = ConcreteLll62TraceStage85.input := by rfl
  rw [link5, ConcreteLll62TraceStage85.stage_correct]
  have link6 : ConcreteLll62TraceStage85.expected = ConcreteLll62TraceStage86.input := by rfl
  rw [link6, ConcreteLll62TraceStage86.stage_correct]
  have link7 : ConcreteLll62TraceStage86.expected = ConcreteLll62TraceStage87.input := by rfl
  rw [link7, ConcreteLll62TraceStage87.stage_correct]
  have link8 : ConcreteLll62TraceStage87.expected = ConcreteLll62TraceStage88.input := by rfl
  rw [link8, ConcreteLll62TraceStage88.stage_correct]
  have link9 : ConcreteLll62TraceStage88.expected = ConcreteLll62TraceStage89.input := by rfl
  rw [link9, ConcreteLll62TraceStage89.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup07.allSteps_valid,
    ConcreteLll62TraceStage80.steps_valid,
    ConcreteLll62TraceStage81.steps_valid,
    ConcreteLll62TraceStage82.steps_valid,
    ConcreteLll62TraceStage83.steps_valid,
    ConcreteLll62TraceStage84.steps_valid,
    ConcreteLll62TraceStage85.steps_valid,
    ConcreteLll62TraceStage86.steps_valid,
    ConcreteLll62TraceStage87.steps_valid,
    ConcreteLll62TraceStage88.steps_valid,
    ConcreteLll62TraceStage89.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup08
