import SchoofPsi17FirstTwoDoubleData

namespace Cryptopals.SchoofPsi17FirstTwoDoubleStep6
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstTwoDoubleData.z2 Cryptopals.SchoofPsi17FirstTwoDoubleData.z2 = Cryptopals.SchoofPsi17FirstTwoDoubleData.z4 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstTwoDoubleStep6
