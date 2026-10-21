import SchoofPsi17FirstFourDoubleData

namespace Cryptopals.SchoofPsi17FirstFourDoubleStep11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 2 Cryptopals.SchoofPsi17FirstFourDoubleData.s = Cryptopals.SchoofPsi17FirstFourDoubleData.twoS := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFourDoubleStep11
