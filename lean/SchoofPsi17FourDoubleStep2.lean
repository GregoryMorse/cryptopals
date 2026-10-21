import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep2
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FourDoubleData.yy Cryptopals.SchoofPsi17FourDoubleData.yy = Cryptopals.SchoofPsi17FourDoubleData.yyyy := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep2
