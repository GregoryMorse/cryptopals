import ConcreteLll62TableGroup03
import ConcreteLll62TraceStage46
import ConcreteLll62TraceStage47
import ConcreteLll62TraceStage48
import ConcreteLll62TraceStage49
import ConcreteLll62TraceStage50
import ConcreteLll62TraceStage51
import ConcreteLll62TraceStage52
import ConcreteLll62TraceStage53
import ConcreteLll62TraceStage54
import ConcreteLll62TraceStage55
import ConcreteLll62TraceStage56
import ConcreteLll62TraceStage57
import ConcreteLll62TraceStage58
import ConcreteLll62TraceStage59
import ConcreteLll62TraceStage60
import ConcreteLll62TraceStage61

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge03

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage46.steps.drop 59) ++
    ConcreteLll62TraceStage47.steps ++
    ConcreteLll62TraceStage48.steps ++
    ConcreteLll62TraceStage49.steps ++
    ConcreteLll62TraceStage50.steps ++
    ConcreteLll62TraceStage51.steps ++
    ConcreteLll62TraceStage52.steps ++
    ConcreteLll62TraceStage53.steps ++
    ConcreteLll62TraceStage54.steps ++
    ConcreteLll62TraceStage55.steps ++
    ConcreteLll62TraceStage56.steps ++
    ConcreteLll62TraceStage57.steps ++
    ConcreteLll62TraceStage58.steps ++
    ConcreteLll62TraceStage59.steps ++
    ConcreteLll62TraceStage60.steps ++
    (ConcreteLll62TraceStage61.steps.take 71)

theorem receipt_equal : ConcreteLll62TableGroup03.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge03
