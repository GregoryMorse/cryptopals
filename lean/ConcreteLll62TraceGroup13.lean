import ConcreteLll62TraceGroup12
import ConcreteLll62TraceStage130
import ConcreteLll62TraceStage131
import ConcreteLll62TraceStage132
import ConcreteLll62TraceStage133
import ConcreteLll62TraceStage134
import ConcreteLll62TraceStage135
import ConcreteLll62TraceStage136
import ConcreteLll62TraceStage137
import ConcreteLll62TraceStage138
import ConcreteLll62TraceStage139

/-! Composition of checked Challenge 62 LLL stages 130 through 139. -/
namespace Cryptopals.ConcreteLll62TraceGroup13

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup12.allSteps ++
    ConcreteLll62TraceStage130.steps ++
    ConcreteLll62TraceStage131.steps ++
    ConcreteLll62TraceStage132.steps ++
    ConcreteLll62TraceStage133.steps ++
    ConcreteLll62TraceStage134.steps ++
    ConcreteLll62TraceStage135.steps ++
    ConcreteLll62TraceStage136.steps ++
    ConcreteLll62TraceStage137.steps ++
    ConcreteLll62TraceStage138.steps ++
    ConcreteLll62TraceStage139.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage139.expected := by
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
  rw [ConcreteLll62TraceGroup12.correct]
  have link0 : ConcreteLll62TraceStage129.expected = ConcreteLll62TraceStage130.input := by rfl
  rw [link0, ConcreteLll62TraceStage130.stage_correct]
  have link1 : ConcreteLll62TraceStage130.expected = ConcreteLll62TraceStage131.input := by rfl
  rw [link1, ConcreteLll62TraceStage131.stage_correct]
  have link2 : ConcreteLll62TraceStage131.expected = ConcreteLll62TraceStage132.input := by rfl
  rw [link2, ConcreteLll62TraceStage132.stage_correct]
  have link3 : ConcreteLll62TraceStage132.expected = ConcreteLll62TraceStage133.input := by rfl
  rw [link3, ConcreteLll62TraceStage133.stage_correct]
  have link4 : ConcreteLll62TraceStage133.expected = ConcreteLll62TraceStage134.input := by rfl
  rw [link4, ConcreteLll62TraceStage134.stage_correct]
  have link5 : ConcreteLll62TraceStage134.expected = ConcreteLll62TraceStage135.input := by rfl
  rw [link5, ConcreteLll62TraceStage135.stage_correct]
  have link6 : ConcreteLll62TraceStage135.expected = ConcreteLll62TraceStage136.input := by rfl
  rw [link6, ConcreteLll62TraceStage136.stage_correct]
  have link7 : ConcreteLll62TraceStage136.expected = ConcreteLll62TraceStage137.input := by rfl
  rw [link7, ConcreteLll62TraceStage137.stage_correct]
  have link8 : ConcreteLll62TraceStage137.expected = ConcreteLll62TraceStage138.input := by rfl
  rw [link8, ConcreteLll62TraceStage138.stage_correct]
  have link9 : ConcreteLll62TraceStage138.expected = ConcreteLll62TraceStage139.input := by rfl
  rw [link9, ConcreteLll62TraceStage139.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup12.allSteps_valid,
    ConcreteLll62TraceStage130.steps_valid,
    ConcreteLll62TraceStage131.steps_valid,
    ConcreteLll62TraceStage132.steps_valid,
    ConcreteLll62TraceStage133.steps_valid,
    ConcreteLll62TraceStage134.steps_valid,
    ConcreteLll62TraceStage135.steps_valid,
    ConcreteLll62TraceStage136.steps_valid,
    ConcreteLll62TraceStage137.steps_valid,
    ConcreteLll62TraceStage138.steps_valid,
    ConcreteLll62TraceStage139.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup13
