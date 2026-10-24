import ConcreteLll62TableGroup06
import ConcreteLll62TraceStage92
import ConcreteLll62TraceStage93
import ConcreteLll62TraceStage94
import ConcreteLll62TraceStage95
import ConcreteLll62TraceStage96
import ConcreteLll62TraceStage97
import ConcreteLll62TraceStage98
import ConcreteLll62TraceStage99
import ConcreteLll62TraceStage100
import ConcreteLll62TraceStage101
import ConcreteLll62TraceStage102
import ConcreteLll62TraceStage103
import ConcreteLll62TraceStage104
import ConcreteLll62TraceStage105
import ConcreteLll62TraceStage106

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge06

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage92.steps.drop 9) ++
    ConcreteLll62TraceStage93.steps ++
    ConcreteLll62TraceStage94.steps ++
    ConcreteLll62TraceStage95.steps ++
    ConcreteLll62TraceStage96.steps ++
    ConcreteLll62TraceStage97.steps ++
    ConcreteLll62TraceStage98.steps ++
    ConcreteLll62TraceStage99.steps ++
    ConcreteLll62TraceStage100.steps ++
    ConcreteLll62TraceStage101.steps ++
    ConcreteLll62TraceStage102.steps ++
    ConcreteLll62TraceStage103.steps ++
    ConcreteLll62TraceStage104.steps ++
    ConcreteLll62TraceStage105.steps ++
    (ConcreteLll62TraceStage106.steps.take 53)

theorem receipt_equal : ConcreteLll62TableGroup06.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge06
