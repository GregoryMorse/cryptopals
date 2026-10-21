import ConcreteLll62TraceGroup03
import ConcreteLll62TraceStage40
import ConcreteLll62TraceStage41
import ConcreteLll62TraceStage42
import ConcreteLll62TraceStage43
import ConcreteLll62TraceStage44
import ConcreteLll62TraceStage45
import ConcreteLll62TraceStage46
import ConcreteLll62TraceStage47
import ConcreteLll62TraceStage48
import ConcreteLll62TraceStage49

/-! Composition of checked Challenge 62 LLL stages 40 through 49. -/
namespace Cryptopals.ConcreteLll62TraceGroup04

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup03.allSteps ++
    ConcreteLll62TraceStage40.steps ++
    ConcreteLll62TraceStage41.steps ++
    ConcreteLll62TraceStage42.steps ++
    ConcreteLll62TraceStage43.steps ++
    ConcreteLll62TraceStage44.steps ++
    ConcreteLll62TraceStage45.steps ++
    ConcreteLll62TraceStage46.steps ++
    ConcreteLll62TraceStage47.steps ++
    ConcreteLll62TraceStage48.steps ++
    ConcreteLll62TraceStage49.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage49.expected := by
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
  rw [ConcreteLll62TraceGroup03.correct]
  have link0 : ConcreteLll62TraceStage39.expected = ConcreteLll62TraceStage40.input := by rfl
  rw [link0, ConcreteLll62TraceStage40.stage_correct]
  have link1 : ConcreteLll62TraceStage40.expected = ConcreteLll62TraceStage41.input := by rfl
  rw [link1, ConcreteLll62TraceStage41.stage_correct]
  have link2 : ConcreteLll62TraceStage41.expected = ConcreteLll62TraceStage42.input := by rfl
  rw [link2, ConcreteLll62TraceStage42.stage_correct]
  have link3 : ConcreteLll62TraceStage42.expected = ConcreteLll62TraceStage43.input := by rfl
  rw [link3, ConcreteLll62TraceStage43.stage_correct]
  have link4 : ConcreteLll62TraceStage43.expected = ConcreteLll62TraceStage44.input := by rfl
  rw [link4, ConcreteLll62TraceStage44.stage_correct]
  have link5 : ConcreteLll62TraceStage44.expected = ConcreteLll62TraceStage45.input := by rfl
  rw [link5, ConcreteLll62TraceStage45.stage_correct]
  have link6 : ConcreteLll62TraceStage45.expected = ConcreteLll62TraceStage46.input := by rfl
  rw [link6, ConcreteLll62TraceStage46.stage_correct]
  have link7 : ConcreteLll62TraceStage46.expected = ConcreteLll62TraceStage47.input := by rfl
  rw [link7, ConcreteLll62TraceStage47.stage_correct]
  have link8 : ConcreteLll62TraceStage47.expected = ConcreteLll62TraceStage48.input := by rfl
  rw [link8, ConcreteLll62TraceStage48.stage_correct]
  have link9 : ConcreteLll62TraceStage48.expected = ConcreteLll62TraceStage49.input := by rfl
  rw [link9, ConcreteLll62TraceStage49.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup03.allSteps_valid,
    ConcreteLll62TraceStage40.steps_valid,
    ConcreteLll62TraceStage41.steps_valid,
    ConcreteLll62TraceStage42.steps_valid,
    ConcreteLll62TraceStage43.steps_valid,
    ConcreteLll62TraceStage44.steps_valid,
    ConcreteLll62TraceStage45.steps_valid,
    ConcreteLll62TraceStage46.steps_valid,
    ConcreteLll62TraceStage47.steps_valid,
    ConcreteLll62TraceStage48.steps_valid,
    ConcreteLll62TraceStage49.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup04
