import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 2 Cryptopals.SchoofPsi17FourDoubleData.s = Cryptopals.SchoofPsi17FourDoubleData.twoS := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep11
