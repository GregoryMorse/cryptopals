import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep3
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.four.x Cryptopals.SchoofPsi17FourDoubleData.yy = Cryptopals.SchoofPsi17FourDoubleData.xyy := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep3
