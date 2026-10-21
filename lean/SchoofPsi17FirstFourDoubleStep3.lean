import SchoofPsi17FirstFourDoubleData

namespace Cryptopals.SchoofPsi17FirstFourDoubleStep3
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.firstFour.x Cryptopals.SchoofPsi17FirstFourDoubleData.yy = Cryptopals.SchoofPsi17FirstFourDoubleData.xyy := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFourDoubleStep3
