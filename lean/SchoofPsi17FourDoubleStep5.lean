import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep5
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.four.z Cryptopals.SchoofPsi17ScalarData.four.z = Cryptopals.SchoofPsi17FourDoubleData.z2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep5
