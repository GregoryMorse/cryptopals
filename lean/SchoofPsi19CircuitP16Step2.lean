import SchoofPsi19CircuitP16Data

namespace Cryptopals.SchoofPsi19CircuitP16Step2
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19CircuitP16Data.yy Cryptopals.SchoofPsi19CircuitP16Data.yy = Cryptopals.SchoofPsi19CircuitP16Data.yyyy := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP16Step2
