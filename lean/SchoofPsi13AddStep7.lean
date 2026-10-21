import SchoofPsi13JacobianSource
import SchoofPsi13AddData

/-! One kernel-checked Ψ₁₃ Jacobian source operation. -/
namespace Cryptopals.SchoofPsi13AddStep7

open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13ScanData
open Cryptopals.SchoofPsi13AddData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairMul secondY z1Cube = s2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13AddStep7
