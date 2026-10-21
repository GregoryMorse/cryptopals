import SchoofPsi19CircuitP16Data

namespace Cryptopals.SchoofPsi19CircuitP16Step4
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 4 Cryptopals.SchoofPsi19CircuitP16Data.xyy = Cryptopals.SchoofPsi19CircuitP16Data.s := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP16Step4
