import SchoofPsi11ScanData
import SchoofPsi11FastPair

/-! Independent checks of projective coordinate cross-products for the
    proposed modulo-11 Frobenius trace scan. -/
namespace Cryptopals.SchoofPsi11ScanCross

open Cryptopals.SchoofPsi11ScanData

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem target_z_squared :
    Cryptopals.SchoofPsi11FastPair.pairMul targetZ targetZ = targetZSquared := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11ScanCross
