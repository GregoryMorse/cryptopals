import SchoofPsi17ClassicalData

namespace Cryptopals.SchoofPsi17ClassicalStep0

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi6 psi4Cube = nineLeftCore := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep0
