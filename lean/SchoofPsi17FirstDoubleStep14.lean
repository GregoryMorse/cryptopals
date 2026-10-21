import SchoofPsi17FirstDoubleData

namespace Cryptopals.SchoofPsi17FirstDoubleStep14
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstDoubleData.m Cryptopals.SchoofPsi17FirstDoubleData.sx3 = Cryptopals.SchoofPsi17FirstDoubleData.mx := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstDoubleStep14
