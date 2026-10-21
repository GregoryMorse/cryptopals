import SchoofPsi19CircuitF8Data

namespace Cryptopals.SchoofPsi19CircuitF8Step12
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitF8Data.mm Cryptopals.SchoofPsi19CircuitF8Data.twoS = Cryptopals.SchoofPsi19CircuitF8Data.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF8Step12
