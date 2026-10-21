import SchoofPsi17FirstTwoDoubleData

namespace Cryptopals.SchoofPsi17FirstTwoDoubleStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairAdd Cryptopals.SchoofPsi17FirstTwoDoubleData.threeXX Cryptopals.SchoofPsi17FirstTwoDoubleData.az4 = Cryptopals.SchoofPsi17FirstTwoDoubleData.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstTwoDoubleStep9
