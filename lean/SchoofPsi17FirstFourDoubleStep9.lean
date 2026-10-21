import SchoofPsi17FirstFourDoubleData

namespace Cryptopals.SchoofPsi17FirstFourDoubleStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairAdd Cryptopals.SchoofPsi17FirstFourDoubleData.threeXX Cryptopals.SchoofPsi17FirstFourDoubleData.az4 = Cryptopals.SchoofPsi17FirstFourDoubleData.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFourDoubleStep9
