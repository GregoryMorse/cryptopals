import ConcreteLll62TraceGroup02
import ConcreteLll62TraceStage30
import ConcreteLll62TraceStage31
import ConcreteLll62TraceStage32
import ConcreteLll62TraceStage33
import ConcreteLll62TraceStage34
import ConcreteLll62TraceStage35
import ConcreteLll62TraceStage36
import ConcreteLll62TraceStage37
import ConcreteLll62TraceStage38
import ConcreteLll62TraceStage39

/-! Composition of checked Challenge 62 LLL stages 30 through 39. -/
namespace Cryptopals.ConcreteLll62TraceGroup03

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup02.allSteps ++
    ConcreteLll62TraceStage30.steps ++
    ConcreteLll62TraceStage31.steps ++
    ConcreteLll62TraceStage32.steps ++
    ConcreteLll62TraceStage33.steps ++
    ConcreteLll62TraceStage34.steps ++
    ConcreteLll62TraceStage35.steps ++
    ConcreteLll62TraceStage36.steps ++
    ConcreteLll62TraceStage37.steps ++
    ConcreteLll62TraceStage38.steps ++
    ConcreteLll62TraceStage39.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage39.expected := by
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
  rw [ConcreteLll62TraceGroup02.correct]
  have link0 : ConcreteLll62TraceStage29.expected = ConcreteLll62TraceStage30.input := by rfl
  rw [link0, ConcreteLll62TraceStage30.stage_correct]
  have link1 : ConcreteLll62TraceStage30.expected = ConcreteLll62TraceStage31.input := by rfl
  rw [link1, ConcreteLll62TraceStage31.stage_correct]
  have link2 : ConcreteLll62TraceStage31.expected = ConcreteLll62TraceStage32.input := by rfl
  rw [link2, ConcreteLll62TraceStage32.stage_correct]
  have link3 : ConcreteLll62TraceStage32.expected = ConcreteLll62TraceStage33.input := by rfl
  rw [link3, ConcreteLll62TraceStage33.stage_correct]
  have link4 : ConcreteLll62TraceStage33.expected = ConcreteLll62TraceStage34.input := by rfl
  rw [link4, ConcreteLll62TraceStage34.stage_correct]
  have link5 : ConcreteLll62TraceStage34.expected = ConcreteLll62TraceStage35.input := by rfl
  rw [link5, ConcreteLll62TraceStage35.stage_correct]
  have link6 : ConcreteLll62TraceStage35.expected = ConcreteLll62TraceStage36.input := by rfl
  rw [link6, ConcreteLll62TraceStage36.stage_correct]
  have link7 : ConcreteLll62TraceStage36.expected = ConcreteLll62TraceStage37.input := by rfl
  rw [link7, ConcreteLll62TraceStage37.stage_correct]
  have link8 : ConcreteLll62TraceStage37.expected = ConcreteLll62TraceStage38.input := by rfl
  rw [link8, ConcreteLll62TraceStage38.stage_correct]
  have link9 : ConcreteLll62TraceStage38.expected = ConcreteLll62TraceStage39.input := by rfl
  rw [link9, ConcreteLll62TraceStage39.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup02.allSteps_valid,
    ConcreteLll62TraceStage30.steps_valid,
    ConcreteLll62TraceStage31.steps_valid,
    ConcreteLll62TraceStage32.steps_valid,
    ConcreteLll62TraceStage33.steps_valid,
    ConcreteLll62TraceStage34.steps_valid,
    ConcreteLll62TraceStage35.steps_valid,
    ConcreteLll62TraceStage36.steps_valid,
    ConcreteLll62TraceStage37.steps_valid,
    ConcreteLll62TraceStage38.steps_valid,
    ConcreteLll62TraceStage39.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup03
