import SchoofPsi19CircuitP16Data

namespace Cryptopals.SchoofPsi19CircuitP16Step12
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitP16Data.mm Cryptopals.SchoofPsi19CircuitP16Data.twoS = Cryptopals.SchoofPsi19CircuitP16Data.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP16Step12
