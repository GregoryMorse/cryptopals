import ConcreteLll62TableGroup09
import ConcreteLll62TraceStage139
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
import ConcreteLll62TraceStage150
import ConcreteLll62TraceStage151
import ConcreteLll62TraceStage152
import ConcreteLll62TraceStage153
import ConcreteLll62TraceStage154

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge09

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage139.steps.drop 76) ++
    ConcreteLll62TraceStage140.steps ++
    ConcreteLll62TraceStage141.steps ++
    ConcreteLll62TraceStage142.steps ++
    ConcreteLll62TraceStage143.steps ++
    ConcreteLll62TraceStage144.steps ++
    ConcreteLll62TraceStage145.steps ++
    ConcreteLll62TraceStage146.steps ++
    ConcreteLll62TraceStage147.steps ++
    ConcreteLll62TraceStage148.steps ++
    ConcreteLll62TraceStage149.steps ++
    ConcreteLll62TraceStage150.steps ++
    ConcreteLll62TraceStage151.steps ++
    ConcreteLll62TraceStage152.steps ++
    ConcreteLll62TraceStage153.steps ++
    ConcreteLll62TraceStage154.steps

theorem receipt_equal : ConcreteLll62TableGroup09.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge09
