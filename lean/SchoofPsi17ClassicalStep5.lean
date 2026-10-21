import SchoofPsi17ClassicalStep4

namespace Cryptopals.SchoofPsi17ClassicalStep5

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field tenLeftCore psi7 = tenLeft := by
  decide +kernel

end Cryptopals.SchoofPsi17ClassicalStep5
