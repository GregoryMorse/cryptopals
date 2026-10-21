import SchoofPsi17ClassicalStep0

namespace Cryptopals.SchoofPsi17ClassicalStep1

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field nineLeftCore psi2Square = nineLeft := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep1
