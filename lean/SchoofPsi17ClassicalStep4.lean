import SchoofPsi17ClassicalStep3

namespace Cryptopals.SchoofPsi17ClassicalStep4

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi4Square psi5 = tenLeftCore := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep4
