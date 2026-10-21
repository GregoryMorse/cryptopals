import ConcreteLll62TraceGroup01
import ConcreteLll62TraceStage20
import ConcreteLll62TraceStage21
import ConcreteLll62TraceStage22
import ConcreteLll62TraceStage23
import ConcreteLll62TraceStage24
import ConcreteLll62TraceStage25
import ConcreteLll62TraceStage26
import ConcreteLll62TraceStage27
import ConcreteLll62TraceStage28
import ConcreteLll62TraceStage29

/-! Composition of checked Challenge 62 LLL stages 20 through 29. -/
namespace Cryptopals.ConcreteLll62TraceGroup02

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceGroup01.allSteps ++
    ConcreteLll62TraceStage20.steps ++
    ConcreteLll62TraceStage21.steps ++
    ConcreteLll62TraceStage22.steps ++
    ConcreteLll62TraceStage23.steps ++
    ConcreteLll62TraceStage24.steps ++
    ConcreteLll62TraceStage25.steps ++
    ConcreteLll62TraceStage26.steps ++
    ConcreteLll62TraceStage27.steps ++
    ConcreteLll62TraceStage28.steps ++
    ConcreteLll62TraceStage29.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage29.expected := by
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
  rw [ConcreteLll62TraceGroup01.correct]
  have link0 : ConcreteLll62TraceStage19.expected = ConcreteLll62TraceStage20.input := by rfl
  rw [link0, ConcreteLll62TraceStage20.stage_correct]
  have link1 : ConcreteLll62TraceStage20.expected = ConcreteLll62TraceStage21.input := by rfl
  rw [link1, ConcreteLll62TraceStage21.stage_correct]
  have link2 : ConcreteLll62TraceStage21.expected = ConcreteLll62TraceStage22.input := by rfl
  rw [link2, ConcreteLll62TraceStage22.stage_correct]
  have link3 : ConcreteLll62TraceStage22.expected = ConcreteLll62TraceStage23.input := by rfl
  rw [link3, ConcreteLll62TraceStage23.stage_correct]
  have link4 : ConcreteLll62TraceStage23.expected = ConcreteLll62TraceStage24.input := by rfl
  rw [link4, ConcreteLll62TraceStage24.stage_correct]
  have link5 : ConcreteLll62TraceStage24.expected = ConcreteLll62TraceStage25.input := by rfl
  rw [link5, ConcreteLll62TraceStage25.stage_correct]
  have link6 : ConcreteLll62TraceStage25.expected = ConcreteLll62TraceStage26.input := by rfl
  rw [link6, ConcreteLll62TraceStage26.stage_correct]
  have link7 : ConcreteLll62TraceStage26.expected = ConcreteLll62TraceStage27.input := by rfl
  rw [link7, ConcreteLll62TraceStage27.stage_correct]
  have link8 : ConcreteLll62TraceStage27.expected = ConcreteLll62TraceStage28.input := by rfl
  rw [link8, ConcreteLll62TraceStage28.stage_correct]
  have link9 : ConcreteLll62TraceStage28.expected = ConcreteLll62TraceStage29.input := by rfl
  rw [link9, ConcreteLll62TraceStage29.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceGroup01.allSteps_valid,
    ConcreteLll62TraceStage20.steps_valid,
    ConcreteLll62TraceStage21.steps_valid,
    ConcreteLll62TraceStage22.steps_valid,
    ConcreteLll62TraceStage23.steps_valid,
    ConcreteLll62TraceStage24.steps_valid,
    ConcreteLll62TraceStage25.steps_valid,
    ConcreteLll62TraceStage26.steps_valid,
    ConcreteLll62TraceStage27.steps_valid,
    ConcreteLll62TraceStage28.steps_valid,
    ConcreteLll62TraceStage29.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup02
