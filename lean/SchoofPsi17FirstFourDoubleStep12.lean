import SchoofPsi17FirstFourDoubleData

namespace Cryptopals.SchoofPsi17FirstFourDoubleStep12
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstFourDoubleData.mm Cryptopals.SchoofPsi17FirstFourDoubleData.twoS = Cryptopals.SchoofPsi17FirstFourDoubleData.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFourDoubleStep12
