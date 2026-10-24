import ConcreteLll62TableGroup07
import ConcreteLll62TraceStage106
import ConcreteLll62TraceStage107
import ConcreteLll62TraceStage108
import ConcreteLll62TraceStage109
import ConcreteLll62TraceStage110
import ConcreteLll62TraceStage111
import ConcreteLll62TraceStage112
import ConcreteLll62TraceStage113
import ConcreteLll62TraceStage114
import ConcreteLll62TraceStage115
import ConcreteLll62TraceStage116
import ConcreteLll62TraceStage117
import ConcreteLll62TraceStage118
import ConcreteLll62TraceStage119
import ConcreteLll62TraceStage120
import ConcreteLll62TraceStage121
import ConcreteLll62TraceStage122
import ConcreteLll62TraceStage123

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge07

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage106.steps.drop 53) ++
    ConcreteLll62TraceStage107.steps ++
    ConcreteLll62TraceStage108.steps ++
    ConcreteLll62TraceStage109.steps ++
    ConcreteLll62TraceStage110.steps ++
    ConcreteLll62TraceStage111.steps ++
    ConcreteLll62TraceStage112.steps ++
    ConcreteLll62TraceStage113.steps ++
    ConcreteLll62TraceStage114.steps ++
    ConcreteLll62TraceStage115.steps ++
    ConcreteLll62TraceStage116.steps ++
    ConcreteLll62TraceStage117.steps ++
    ConcreteLll62TraceStage118.steps ++
    ConcreteLll62TraceStage119.steps ++
    ConcreteLll62TraceStage120.steps ++
    ConcreteLll62TraceStage121.steps ++
    ConcreteLll62TraceStage122.steps ++
    (ConcreteLll62TraceStage123.steps.take 22)

theorem receipt_equal : ConcreteLll62TableGroup07.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge07
