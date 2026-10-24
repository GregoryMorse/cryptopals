import ConcreteLll62TableGroup00
import ConcreteLll62TraceStage00
import ConcreteLll62TraceStage01
import ConcreteLll62TraceStage02
import ConcreteLll62TraceStage03
import ConcreteLll62TraceStage04
import ConcreteLll62TraceStage05
import ConcreteLll62TraceStage06
import ConcreteLll62TraceStage07
import ConcreteLll62TraceStage08
import ConcreteLll62TraceStage09
import ConcreteLll62TraceStage10
import ConcreteLll62TraceStage11
import ConcreteLll62TraceStage12
import ConcreteLll62TraceStage13
import ConcreteLll62TraceStage14

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 0

/-! Bounded exact comparison with the existing row-operation receipt. -/
namespace Cryptopals.ConcreteLll62ReceiptBridge00

def receipt : List LllRowReplay62.Step :=
  ConcreteLll62TraceStage00.steps ++
    ConcreteLll62TraceStage01.steps ++
    ConcreteLll62TraceStage02.steps ++
    ConcreteLll62TraceStage03.steps ++
    ConcreteLll62TraceStage04.steps ++
    ConcreteLll62TraceStage05.steps ++
    ConcreteLll62TraceStage06.steps ++
    ConcreteLll62TraceStage07.steps ++
    ConcreteLll62TraceStage08.steps ++
    ConcreteLll62TraceStage09.steps ++
    ConcreteLll62TraceStage10.steps ++
    ConcreteLll62TraceStage11.steps ++
    ConcreteLll62TraceStage12.steps ++
    ConcreteLll62TraceStage13.steps ++
    (ConcreteLll62TraceStage14.steps.take 41)

theorem receipt_equal : ConcreteLll62TableGroup00.rawSteps = receipt := by
  decide +kernel

end Cryptopals.ConcreteLll62ReceiptBridge00
