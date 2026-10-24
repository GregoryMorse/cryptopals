import ConcreteLll62TableGroup02
import ConcreteLll62TraceStage30
import ConcreteLll62TraceStage31
import ConcreteLll62TraceStage32
import ConcreteLll62TraceStage33
import ConcreteLll62TraceStage34
import ConcreteLll62TraceStage35
import ConcreteLll62TraceStage36
import ConcreteLll62TraceStage37
import ConcreteLll62TraceStage38
import ConcreteLll62TraceStage39
import ConcreteLll62TraceStage40
import ConcreteLll62TraceStage41
import ConcreteLll62TraceStage42
import ConcreteLll62TraceStage43
import ConcreteLll62TraceStage44
import ConcreteLll62TraceStage45
import ConcreteLll62TraceStage46

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge02

def receipt : List LllRowReplay62.Step :=
  (ConcreteLll62TraceStage30.steps.drop 35) ++
    ConcreteLll62TraceStage31.steps ++
    ConcreteLll62TraceStage32.steps ++
    ConcreteLll62TraceStage33.steps ++
    ConcreteLll62TraceStage34.steps ++
    ConcreteLll62TraceStage35.steps ++
    ConcreteLll62TraceStage36.steps ++
    ConcreteLll62TraceStage37.steps ++
    ConcreteLll62TraceStage38.steps ++
    ConcreteLll62TraceStage39.steps ++
    ConcreteLll62TraceStage40.steps ++
    ConcreteLll62TraceStage41.steps ++
    ConcreteLll62TraceStage42.steps ++
    ConcreteLll62TraceStage43.steps ++
    ConcreteLll62TraceStage44.steps ++
    ConcreteLll62TraceStage45.steps ++
    (ConcreteLll62TraceStage46.steps.take 59)

theorem receipt_equal : ConcreteLll62TableGroup02.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge02
