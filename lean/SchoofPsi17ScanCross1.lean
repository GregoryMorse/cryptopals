import SchoofPsi17ScanData
import SchoofPsi17FastPair

/-! Kernel-checked Psi-17 projective trace cross-product. -/
namespace Cryptopals.SchoofPsi17ScanCross1

open Cryptopals.SchoofPsi17ScanData
open Cryptopals.SchoofPsi17FastPair (pairMul)
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem thirteen_z_squared : pairMul thirteenZ thirteenZ = thirteenZSquared := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17ScanCross1
