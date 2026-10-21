import SchoofPsi13ScanData
import SchoofPsi13FastPair

/-! Kernel-checked Ψ₁₃ projective trace cross-product. -/
namespace Cryptopals.SchoofPsi13ScanCross2

open Cryptopals.SchoofPsi13ScanData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem x_right : Cryptopals.SchoofPsi13FastPair.pairMul originX zSquared = xRight := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13ScanCross2
