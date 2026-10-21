import SchoofPsi13ScalarCrossData

namespace Cryptopals.SchoofPsi13ScalarCrossRight
open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofPsi13ScalarCrossData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairMul seven.x sixZSq = right := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13ScalarCrossRight
