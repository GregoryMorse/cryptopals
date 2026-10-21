import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairAdd Cryptopals.SchoofPsi17FourDoubleData.threeXX Cryptopals.SchoofPsi17FourDoubleData.az4 = Cryptopals.SchoofPsi17FourDoubleData.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep9
