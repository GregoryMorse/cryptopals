import SchoofPsi17ClassicalStep7

namespace Cryptopals.SchoofPsi17ClassicalStep8

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : sourceIntegerDifference field tenLeft tenRight = psi10 := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep8
