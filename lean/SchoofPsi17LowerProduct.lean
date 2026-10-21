import SchoofPsi17LowerData

/-! Link the untrusted lower-product array to the checked source loop. -/
namespace Cryptopals.SchoofPsi17LowerProduct

open Cryptopals.SchoofPsi17LowerData
open Cryptopals.SchoofIntBridge

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    lowerProduct = multiplyIntegerLoops field
      Cryptopals.SchoofPsi13ClassicalData.psi8
      Cryptopals.SchoofPsi17ClassicalData.psi9 := by
  decide +kernel

end Cryptopals.SchoofPsi17LowerProduct
