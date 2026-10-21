import SchoofPsi17FirstTwoDoubleData

namespace Cryptopals.SchoofPsi17FirstTwoDoubleStep10
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstTwoDoubleData.m Cryptopals.SchoofPsi17FirstTwoDoubleData.m = Cryptopals.SchoofPsi17FirstTwoDoubleData.mm := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstTwoDoubleStep10
