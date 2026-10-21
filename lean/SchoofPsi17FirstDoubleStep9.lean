import SchoofPsi17FirstDoubleData

namespace Cryptopals.SchoofPsi17FirstDoubleStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairAdd Cryptopals.SchoofPsi17FirstDoubleData.threeXX Cryptopals.SchoofPsi17FirstDoubleData.az4 = Cryptopals.SchoofPsi17FirstDoubleData.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstDoubleStep9
