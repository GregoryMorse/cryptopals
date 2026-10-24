import ConcreteLll62TableGroup05
import ConcreteLll62TraceStage76
import ConcreteLll62TraceStage77
import ConcreteLll62TraceStage78
import ConcreteLll62TraceStage79
import ConcreteLll62TraceStage80
import ConcreteLll62TraceStage81
import ConcreteLll62TraceStage82
import ConcreteLll62TraceStage83
import ConcreteLll62TraceStage84
import ConcreteLll62TraceStage85
import ConcreteLll62TraceStage86
import ConcreteLll62TraceStage87
import ConcreteLll62TraceStage88
import ConcreteLll62TraceStage89
import ConcreteLll62TraceStage90
import ConcreteLll62TraceStage91
import ConcreteLll62TraceStage92

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge05

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage76.steps.drop 73) ++
    ConcreteLll62TraceStage77.steps ++
    ConcreteLll62TraceStage78.steps ++
    ConcreteLll62TraceStage79.steps ++
    ConcreteLll62TraceStage80.steps ++
    ConcreteLll62TraceStage81.steps ++
    ConcreteLll62TraceStage82.steps ++
    ConcreteLll62TraceStage83.steps ++
    ConcreteLll62TraceStage84.steps ++
    ConcreteLll62TraceStage85.steps ++
    ConcreteLll62TraceStage86.steps ++
    ConcreteLll62TraceStage87.steps ++
    ConcreteLll62TraceStage88.steps ++
    ConcreteLll62TraceStage89.steps ++
    ConcreteLll62TraceStage90.steps ++
    ConcreteLll62TraceStage91.steps ++
    (ConcreteLll62TraceStage92.steps.take 9)

theorem receipt_equal : ConcreteLll62TableGroup05.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge05
