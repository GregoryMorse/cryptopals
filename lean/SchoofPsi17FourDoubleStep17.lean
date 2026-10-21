import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep17
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.four.y Cryptopals.SchoofPsi17ScalarData.four.z = Cryptopals.SchoofPsi17FourDoubleData.yz := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep17
