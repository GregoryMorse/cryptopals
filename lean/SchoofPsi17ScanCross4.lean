import SchoofPsi17ScanData
import SchoofPsi17FastPair

/-! Kernel-checked Psi-17 projective trace cross-product. -/
namespace Cryptopals.SchoofPsi17ScanCross4

open Cryptopals.SchoofPsi17ScanData
open Cryptopals.SchoofPsi17FastPair (pairMul)
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem x_left : pairMul totalX thirteenZSquared = xLeft := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17ScanCross4
