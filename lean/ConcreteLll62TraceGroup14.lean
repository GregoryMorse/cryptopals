import ConcreteLll62TraceGroup13
import ConcreteLll62TraceStage140
import ConcreteLll62TraceStage141
import ConcreteLll62TraceStage142
import ConcreteLll62TraceStage143
import ConcreteLll62TraceStage144
import ConcreteLll62TraceStage145
import ConcreteLll62TraceStage146
import ConcreteLll62TraceStage147
import ConcreteLll62TraceStage148
import ConcreteLll62TraceStage149

/-! Composition of checked Challenge 62 LLL stages 140 through 149. -/
namespace Cryptopals.ConcreteLll62TraceGroup14

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup13.allSteps ++
    ConcreteLll62TraceStage140.steps ++
    ConcreteLll62TraceStage141.steps ++
    ConcreteLll62TraceStage142.steps ++
    ConcreteLll62TraceStage143.steps ++
    ConcreteLll62TraceStage144.steps ++
    ConcreteLll62TraceStage145.steps ++
    ConcreteLll62TraceStage146.steps ++
    ConcreteLll62TraceStage147.steps ++
    ConcreteLll62TraceStage148.steps ++
    ConcreteLll62TraceStage149.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage149.expected := by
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
  rw [ConcreteLll62TraceGroup13.correct]
  have link0 : ConcreteLll62TraceStage139.expected = ConcreteLll62TraceStage140.input := by rfl
  rw [link0, ConcreteLll62TraceStage140.stage_correct]
  have link1 : ConcreteLll62TraceStage140.expected = ConcreteLll62TraceStage141.input := by rfl
  rw [link1, ConcreteLll62TraceStage141.stage_correct]
  have link2 : ConcreteLll62TraceStage141.expected = ConcreteLll62TraceStage142.input := by rfl
  rw [link2, ConcreteLll62TraceStage142.stage_correct]
  have link3 : ConcreteLll62TraceStage142.expected = ConcreteLll62TraceStage143.input := by rfl
  rw [link3, ConcreteLll62TraceStage143.stage_correct]
  have link4 : ConcreteLll62TraceStage143.expected = ConcreteLll62TraceStage144.input := by rfl
  rw [link4, ConcreteLll62TraceStage144.stage_correct]
  have link5 : ConcreteLll62TraceStage144.expected = ConcreteLll62TraceStage145.input := by rfl
  rw [link5, ConcreteLll62TraceStage145.stage_correct]
  have link6 : ConcreteLll62TraceStage145.expected = ConcreteLll62TraceStage146.input := by rfl
  rw [link6, ConcreteLll62TraceStage146.stage_correct]
  have link7 : ConcreteLll62TraceStage146.expected = ConcreteLll62TraceStage147.input := by rfl
  rw [link7, ConcreteLll62TraceStage147.stage_correct]
  have link8 : ConcreteLll62TraceStage147.expected = ConcreteLll62TraceStage148.input := by rfl
  rw [link8, ConcreteLll62TraceStage148.stage_correct]
  have link9 : ConcreteLll62TraceStage148.expected = ConcreteLll62TraceStage149.input := by rfl
  rw [link9, ConcreteLll62TraceStage149.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup13.allSteps_valid,
    ConcreteLll62TraceStage140.steps_valid,
    ConcreteLll62TraceStage141.steps_valid,
    ConcreteLll62TraceStage142.steps_valid,
    ConcreteLll62TraceStage143.steps_valid,
    ConcreteLll62TraceStage144.steps_valid,
    ConcreteLll62TraceStage145.steps_valid,
    ConcreteLll62TraceStage146.steps_valid,
    ConcreteLll62TraceStage147.steps_valid,
    ConcreteLll62TraceStage148.steps_valid,
    ConcreteLll62TraceStage149.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup14
