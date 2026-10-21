import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep0
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.four.x Cryptopals.SchoofPsi17ScalarData.four.x = Cryptopals.SchoofPsi17FourDoubleData.xx := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep0
