import SchoofPsi17ClassicalStep2

namespace Cryptopals.SchoofPsi17ClassicalStep3

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : sourceIntegerDifference field nineLeft nineRight = psi9 := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep3
