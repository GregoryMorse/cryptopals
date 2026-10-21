import SchoofPsi19CircuitF2Data

namespace Cryptopals.SchoofPsi19CircuitF2Step9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairAdd Cryptopals.SchoofPsi19CircuitF2Data.threeXX Cryptopals.SchoofPsi19CircuitF2Data.az4 = Cryptopals.SchoofPsi19CircuitF2Data.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF2Step9
