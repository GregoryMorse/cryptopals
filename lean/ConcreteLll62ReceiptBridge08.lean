import ConcreteLll62TableGroup08
import ConcreteLll62TraceStage123
import ConcreteLll62TraceStage124
import ConcreteLll62TraceStage125
import ConcreteLll62TraceStage126
import ConcreteLll62TraceStage127
import ConcreteLll62TraceStage128
import ConcreteLll62TraceStage129
import ConcreteLll62TraceStage130
import ConcreteLll62TraceStage131
import ConcreteLll62TraceStage132
import ConcreteLll62TraceStage133
import ConcreteLll62TraceStage134
import ConcreteLll62TraceStage135
import ConcreteLll62TraceStage136
import ConcreteLll62TraceStage137
import ConcreteLll62TraceStage138
import ConcreteLll62TraceStage139

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge08

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage123.steps.drop 22) ++
    ConcreteLll62TraceStage124.steps ++
    ConcreteLll62TraceStage125.steps ++
    ConcreteLll62TraceStage126.steps ++
    ConcreteLll62TraceStage127.steps ++
    ConcreteLll62TraceStage128.steps ++
    ConcreteLll62TraceStage129.steps ++
    ConcreteLll62TraceStage130.steps ++
    ConcreteLll62TraceStage131.steps ++
    ConcreteLll62TraceStage132.steps ++
    ConcreteLll62TraceStage133.steps ++
    ConcreteLll62TraceStage134.steps ++
    ConcreteLll62TraceStage135.steps ++
    ConcreteLll62TraceStage136.steps ++
    ConcreteLll62TraceStage137.steps ++
    ConcreteLll62TraceStage138.steps ++
    (ConcreteLll62TraceStage139.steps.take 76)

theorem receipt_equal : ConcreteLll62TableGroup08.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge08
