import ConcreteLll62TableGroup04
import ConcreteLll62TraceStage61
import ConcreteLll62TraceStage62
import ConcreteLll62TraceStage63
import ConcreteLll62TraceStage64
import ConcreteLll62TraceStage65
import ConcreteLll62TraceStage66
import ConcreteLll62TraceStage67
import ConcreteLll62TraceStage68
import ConcreteLll62TraceStage69
import ConcreteLll62TraceStage70
import ConcreteLll62TraceStage71
import ConcreteLll62TraceStage72
import ConcreteLll62TraceStage73
import ConcreteLll62TraceStage74
import ConcreteLll62TraceStage75
import ConcreteLll62TraceStage76

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge04

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage61.steps.drop 71) ++
    ConcreteLll62TraceStage62.steps ++
    ConcreteLll62TraceStage63.steps ++
    ConcreteLll62TraceStage64.steps ++
    ConcreteLll62TraceStage65.steps ++
    ConcreteLll62TraceStage66.steps ++
    ConcreteLll62TraceStage67.steps ++
    ConcreteLll62TraceStage68.steps ++
    ConcreteLll62TraceStage69.steps ++
    ConcreteLll62TraceStage70.steps ++
    ConcreteLll62TraceStage71.steps ++
    ConcreteLll62TraceStage72.steps ++
    ConcreteLll62TraceStage73.steps ++
    ConcreteLll62TraceStage74.steps ++
    ConcreteLll62TraceStage75.steps ++
    (ConcreteLll62TraceStage76.steps.take 73)

theorem receipt_equal : ConcreteLll62TableGroup04.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge04
