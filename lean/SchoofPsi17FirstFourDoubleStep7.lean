import SchoofPsi17FirstFourDoubleData

namespace Cryptopals.SchoofPsi17FirstFourDoubleStep7
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17JacobianSource.curveA Cryptopals.SchoofPsi17FirstFourDoubleData.z4 = Cryptopals.SchoofPsi17FirstFourDoubleData.az4 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFourDoubleStep7
