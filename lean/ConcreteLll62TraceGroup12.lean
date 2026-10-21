import ConcreteLll62TraceGroup11
import ConcreteLll62TraceStage120
import ConcreteLll62TraceStage121
import ConcreteLll62TraceStage122
import ConcreteLll62TraceStage123
import ConcreteLll62TraceStage124
import ConcreteLll62TraceStage125
import ConcreteLll62TraceStage126
import ConcreteLll62TraceStage127
import ConcreteLll62TraceStage128
import ConcreteLll62TraceStage129

/-! Composition of checked Challenge 62 LLL stages 120 through 129. -/
namespace Cryptopals.ConcreteLll62TraceGroup12

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup11.allSteps ++
    ConcreteLll62TraceStage120.steps ++
    ConcreteLll62TraceStage121.steps ++
    ConcreteLll62TraceStage122.steps ++
    ConcreteLll62TraceStage123.steps ++
    ConcreteLll62TraceStage124.steps ++
    ConcreteLll62TraceStage125.steps ++
    ConcreteLll62TraceStage126.steps ++
    ConcreteLll62TraceStage127.steps ++
    ConcreteLll62TraceStage128.steps ++
    ConcreteLll62TraceStage129.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage129.expected := by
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
  rw [ConcreteLll62TraceGroup11.correct]
  have link0 : ConcreteLll62TraceStage119.expected = ConcreteLll62TraceStage120.input := by rfl
  rw [link0, ConcreteLll62TraceStage120.stage_correct]
  have link1 : ConcreteLll62TraceStage120.expected = ConcreteLll62TraceStage121.input := by rfl
  rw [link1, ConcreteLll62TraceStage121.stage_correct]
  have link2 : ConcreteLll62TraceStage121.expected = ConcreteLll62TraceStage122.input := by rfl
  rw [link2, ConcreteLll62TraceStage122.stage_correct]
  have link3 : ConcreteLll62TraceStage122.expected = ConcreteLll62TraceStage123.input := by rfl
  rw [link3, ConcreteLll62TraceStage123.stage_correct]
  have link4 : ConcreteLll62TraceStage123.expected = ConcreteLll62TraceStage124.input := by rfl
  rw [link4, ConcreteLll62TraceStage124.stage_correct]
  have link5 : ConcreteLll62TraceStage124.expected = ConcreteLll62TraceStage125.input := by rfl
  rw [link5, ConcreteLll62TraceStage125.stage_correct]
  have link6 : ConcreteLll62TraceStage125.expected = ConcreteLll62TraceStage126.input := by rfl
  rw [link6, ConcreteLll62TraceStage126.stage_correct]
  have link7 : ConcreteLll62TraceStage126.expected = ConcreteLll62TraceStage127.input := by rfl
  rw [link7, ConcreteLll62TraceStage127.stage_correct]
  have link8 : ConcreteLll62TraceStage127.expected = ConcreteLll62TraceStage128.input := by rfl
  rw [link8, ConcreteLll62TraceStage128.stage_correct]
  have link9 : ConcreteLll62TraceStage128.expected = ConcreteLll62TraceStage129.input := by rfl
  rw [link9, ConcreteLll62TraceStage129.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup11.allSteps_valid,
    ConcreteLll62TraceStage120.steps_valid,
    ConcreteLll62TraceStage121.steps_valid,
    ConcreteLll62TraceStage122.steps_valid,
    ConcreteLll62TraceStage123.steps_valid,
    ConcreteLll62TraceStage124.steps_valid,
    ConcreteLll62TraceStage125.steps_valid,
    ConcreteLll62TraceStage126.steps_valid,
    ConcreteLll62TraceStage127.steps_valid,
    ConcreteLll62TraceStage128.steps_valid,
    ConcreteLll62TraceStage129.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup12
