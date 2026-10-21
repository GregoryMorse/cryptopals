import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep14
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FourDoubleData.m Cryptopals.SchoofPsi17FourDoubleData.sx3 = Cryptopals.SchoofPsi17FourDoubleData.mx := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep14
