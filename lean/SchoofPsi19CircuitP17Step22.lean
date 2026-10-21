import SchoofPsi19CircuitP17Data

namespace Cryptopals.SchoofPsi19CircuitP17Step22
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19CircuitP17Data.hz1 Cryptopals.SchoofPsi19ScalarData.p16.z = Cryptopals.SchoofPsi19CircuitP17Data.z3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP17Step22
