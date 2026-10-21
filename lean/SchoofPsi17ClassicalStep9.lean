import SchoofPsi17ClassicalStep8

namespace Cryptopals.SchoofPsi17ClassicalStep9

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi8 psi8 = eightSquare := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep9
