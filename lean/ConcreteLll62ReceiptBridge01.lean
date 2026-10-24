import ConcreteLll62TableGroup01
import ConcreteLll62TraceStage14
import ConcreteLll62TraceStage15
import ConcreteLll62TraceStage16
import ConcreteLll62TraceStage17
import ConcreteLll62TraceStage18
import ConcreteLll62TraceStage19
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
import ConcreteLll62TraceStage30

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge01

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage14.steps.drop 41) ++
    ConcreteLll62TraceStage15.steps ++
    ConcreteLll62TraceStage16.steps ++
    ConcreteLll62TraceStage17.steps ++
    ConcreteLll62TraceStage18.steps ++
    ConcreteLll62TraceStage19.steps ++
    ConcreteLll62TraceStage20.steps ++
    ConcreteLll62TraceStage21.steps ++
    ConcreteLll62TraceStage22.steps ++
    ConcreteLll62TraceStage23.steps ++
    ConcreteLll62TraceStage24.steps ++
    ConcreteLll62TraceStage25.steps ++
    ConcreteLll62TraceStage26.steps ++
    ConcreteLll62TraceStage27.steps ++
    ConcreteLll62TraceStage28.steps ++
    ConcreteLll62TraceStage29.steps ++
    (ConcreteLll62TraceStage30.steps.take 35)

theorem receipt_equal : ConcreteLll62TableGroup01.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge01
