import SchoofPsi17ClassicalStep1

namespace Cryptopals.SchoofPsi17ClassicalStep2

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi3 psi5Cube = nineRight := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep2
