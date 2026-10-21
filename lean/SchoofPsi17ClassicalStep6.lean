import SchoofPsi17ClassicalStep5

namespace Cryptopals.SchoofPsi17ClassicalStep6

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi3 psi5 = tenRightCore := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep6
