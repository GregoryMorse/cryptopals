import SchoofPsi13ScanData
import SchoofPsi13FastPair

/-! Kernel-checked Ψ₁₃ projective trace cross-product. -/
namespace Cryptopals.SchoofPsi13ScanCross0

open Cryptopals.SchoofPsi13ScanData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem z_squared : Cryptopals.SchoofPsi13FastPair.pairMul totalZ totalZ = zSquared := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13ScanCross0
