import ConcreteLll62TraceStage00
import ConcreteLll62TraceStage01

/-! Join the first two independently checked LLL replay stages. -/
namespace Cryptopals.ConcreteLll62TracePair

open Cryptopals.LllRowReplay62

theorem state_link :
    ConcreteLll62TraceStage00.expected =
      ConcreteLll62TraceStage01.input := by
  rfl

theorem first_two_stages :
    replay ConcreteLll62TraceStage00.input
      (ConcreteLll62TraceStage00.steps ++ ConcreteLll62TraceStage01.steps) =
      ConcreteLll62TraceStage01.expected := by
  rw [replay_append, ConcreteLll62TraceStage00.stage_correct,
    state_link, ConcreteLll62TraceStage01.stage_correct]

end Cryptopals.ConcreteLll62TracePair
