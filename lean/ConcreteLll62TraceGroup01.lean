import ConcreteLll62TraceGroup00
import ConcreteLll62TraceStage10
import ConcreteLll62TraceStage11
import ConcreteLll62TraceStage12
import ConcreteLll62TraceStage13
import ConcreteLll62TraceStage14
import ConcreteLll62TraceStage15
import ConcreteLll62TraceStage16
import ConcreteLll62TraceStage17
import ConcreteLll62TraceStage18
import ConcreteLll62TraceStage19

/-! Composition of checked Challenge 62 LLL stages 10 through 19. -/
namespace Cryptopals.ConcreteLll62TraceGroup01

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup00.allSteps ++
    ConcreteLll62TraceStage10.steps ++
    ConcreteLll62TraceStage11.steps ++
    ConcreteLll62TraceStage12.steps ++
    ConcreteLll62TraceStage13.steps ++
    ConcreteLll62TraceStage14.steps ++
    ConcreteLll62TraceStage15.steps ++
    ConcreteLll62TraceStage16.steps ++
    ConcreteLll62TraceStage17.steps ++
    ConcreteLll62TraceStage18.steps ++
    ConcreteLll62TraceStage19.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage19.expected := by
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
  rw [ConcreteLll62TraceGroup00.correct]
  have link0 : ConcreteLll62TraceStage09.expected = ConcreteLll62TraceStage10.input := by rfl
  rw [link0, ConcreteLll62TraceStage10.stage_correct]
  have link1 : ConcreteLll62TraceStage10.expected = ConcreteLll62TraceStage11.input := by rfl
  rw [link1, ConcreteLll62TraceStage11.stage_correct]
  have link2 : ConcreteLll62TraceStage11.expected = ConcreteLll62TraceStage12.input := by rfl
  rw [link2, ConcreteLll62TraceStage12.stage_correct]
  have link3 : ConcreteLll62TraceStage12.expected = ConcreteLll62TraceStage13.input := by rfl
  rw [link3, ConcreteLll62TraceStage13.stage_correct]
  have link4 : ConcreteLll62TraceStage13.expected = ConcreteLll62TraceStage14.input := by rfl
  rw [link4, ConcreteLll62TraceStage14.stage_correct]
  have link5 : ConcreteLll62TraceStage14.expected = ConcreteLll62TraceStage15.input := by rfl
  rw [link5, ConcreteLll62TraceStage15.stage_correct]
  have link6 : ConcreteLll62TraceStage15.expected = ConcreteLll62TraceStage16.input := by rfl
  rw [link6, ConcreteLll62TraceStage16.stage_correct]
  have link7 : ConcreteLll62TraceStage16.expected = ConcreteLll62TraceStage17.input := by rfl
  rw [link7, ConcreteLll62TraceStage17.stage_correct]
  have link8 : ConcreteLll62TraceStage17.expected = ConcreteLll62TraceStage18.input := by rfl
  rw [link8, ConcreteLll62TraceStage18.stage_correct]
  have link9 : ConcreteLll62TraceStage18.expected = ConcreteLll62TraceStage19.input := by rfl
  rw [link9, ConcreteLll62TraceStage19.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup00.allSteps_valid,
    ConcreteLll62TraceStage10.steps_valid,
    ConcreteLll62TraceStage11.steps_valid,
    ConcreteLll62TraceStage12.steps_valid,
    ConcreteLll62TraceStage13.steps_valid,
    ConcreteLll62TraceStage14.steps_valid,
    ConcreteLll62TraceStage15.steps_valid,
    ConcreteLll62TraceStage16.steps_valid,
    ConcreteLll62TraceStage17.steps_valid,
    ConcreteLll62TraceStage18.steps_valid,
    ConcreteLll62TraceStage19.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup01
