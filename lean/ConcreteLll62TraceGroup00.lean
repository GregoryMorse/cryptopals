import ConcreteLll62TraceStage00
import ConcreteLll62TraceStage01
import ConcreteLll62TraceStage02
import ConcreteLll62TraceStage03
import ConcreteLll62TraceStage04
import ConcreteLll62TraceStage05
import ConcreteLll62TraceStage06
import ConcreteLll62TraceStage07
import ConcreteLll62TraceStage08
import ConcreteLll62TraceStage09

/-! Composition of checked Challenge 62 LLL stages 0 through 9. -/
namespace Cryptopals.ConcreteLll62TraceGroup00

open Cryptopals.LllRowReplay62

def allSteps : List Step :=
  ConcreteLll62TraceStage00.steps ++
    ConcreteLll62TraceStage01.steps ++
    ConcreteLll62TraceStage02.steps ++
    ConcreteLll62TraceStage03.steps ++
    ConcreteLll62TraceStage04.steps ++
    ConcreteLll62TraceStage05.steps ++
    ConcreteLll62TraceStage06.steps ++
    ConcreteLll62TraceStage07.steps ++
    ConcreteLll62TraceStage08.steps ++
    ConcreteLll62TraceStage09.steps

theorem correct :
    replay ConcreteLll62TraceStage00.input allSteps =
      ConcreteLll62TraceStage09.expected := by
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
  rw [ConcreteLll62TraceStage00.stage_correct]
  have link1 : ConcreteLll62TraceStage00.expected = ConcreteLll62TraceStage01.input := by rfl
  rw [link1, ConcreteLll62TraceStage01.stage_correct]
  have link2 : ConcreteLll62TraceStage01.expected = ConcreteLll62TraceStage02.input := by rfl
  rw [link2, ConcreteLll62TraceStage02.stage_correct]
  have link3 : ConcreteLll62TraceStage02.expected = ConcreteLll62TraceStage03.input := by rfl
  rw [link3, ConcreteLll62TraceStage03.stage_correct]
  have link4 : ConcreteLll62TraceStage03.expected = ConcreteLll62TraceStage04.input := by rfl
  rw [link4, ConcreteLll62TraceStage04.stage_correct]
  have link5 : ConcreteLll62TraceStage04.expected = ConcreteLll62TraceStage05.input := by rfl
  rw [link5, ConcreteLll62TraceStage05.stage_correct]
  have link6 : ConcreteLll62TraceStage05.expected = ConcreteLll62TraceStage06.input := by rfl
  rw [link6, ConcreteLll62TraceStage06.stage_correct]
  have link7 : ConcreteLll62TraceStage06.expected = ConcreteLll62TraceStage07.input := by rfl
  rw [link7, ConcreteLll62TraceStage07.stage_correct]
  have link8 : ConcreteLll62TraceStage07.expected = ConcreteLll62TraceStage08.input := by rfl
  rw [link8, ConcreteLll62TraceStage08.stage_correct]
  have link9 : ConcreteLll62TraceStage08.expected = ConcreteLll62TraceStage09.input := by rfl
  rw [link9, ConcreteLll62TraceStage09.stage_correct]

theorem allSteps_valid :
    allSteps.all (validStep 22) = true := by
  simp [allSteps,
    ConcreteLll62TraceStage00.steps_valid,
    ConcreteLll62TraceStage01.steps_valid,
    ConcreteLll62TraceStage02.steps_valid,
    ConcreteLll62TraceStage03.steps_valid,
    ConcreteLll62TraceStage04.steps_valid,
    ConcreteLll62TraceStage05.steps_valid,
    ConcreteLll62TraceStage06.steps_valid,
    ConcreteLll62TraceStage07.steps_valid,
    ConcreteLll62TraceStage08.steps_valid,
    ConcreteLll62TraceStage09.steps_valid
  ]

end Cryptopals.ConcreteLll62TraceGroup00
