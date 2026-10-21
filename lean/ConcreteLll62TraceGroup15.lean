import ConcreteLll62TraceGroup14
import ConcreteLll62TraceStage150
import ConcreteLll62TraceStage151
import ConcreteLll62TraceStage152
import ConcreteLll62TraceStage153
import ConcreteLll62TraceStage154

/-! Composition of checked Challenge 62 LLL stages 150 through 154. -/
namespace Cryptopals.ConcreteLll62TraceGroup15

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup14.allSteps ++
    ConcreteLll62TraceStage150.steps ++
    ConcreteLll62TraceStage151.steps ++
    ConcreteLll62TraceStage152.steps ++
    ConcreteLll62TraceStage153.steps ++
    ConcreteLll62TraceStage154.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage154.expected := by
  unfold allSteps
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [replay_append]
  rw [ConcreteLll62TraceGroup14.correct]
  have link0 : ConcreteLll62TraceStage149.expected = ConcreteLll62TraceStage150.input := by rfl
  rw [link0, ConcreteLll62TraceStage150.stage_correct]
  have link1 : ConcreteLll62TraceStage150.expected = ConcreteLll62TraceStage151.input := by rfl
  rw [link1, ConcreteLll62TraceStage151.stage_correct]
  have link2 : ConcreteLll62TraceStage151.expected = ConcreteLll62TraceStage152.input := by rfl
  rw [link2, ConcreteLll62TraceStage152.stage_correct]
  have link3 : ConcreteLll62TraceStage152.expected = ConcreteLll62TraceStage153.input := by rfl
  rw [link3, ConcreteLll62TraceStage153.stage_correct]
  have link4 : ConcreteLll62TraceStage153.expected = ConcreteLll62TraceStage154.input := by rfl
  rw [link4, ConcreteLll62TraceStage154.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup14.allSteps_valid,
    ConcreteLll62TraceStage150.steps_valid,
    ConcreteLll62TraceStage151.steps_valid,
    ConcreteLll62TraceStage152.steps_valid,
    ConcreteLll62TraceStage153.steps_valid,
    ConcreteLll62TraceStage154.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup15
