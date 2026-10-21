import SchoofPsi17ClassicalStep6

namespace Cryptopals.SchoofPsi17ClassicalStep7

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field tenRightCore psi6Square = tenRight := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep7
