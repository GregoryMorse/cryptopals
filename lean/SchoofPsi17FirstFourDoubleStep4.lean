import SchoofPsi17FirstFourDoubleData

namespace Cryptopals.SchoofPsi17FirstFourDoubleStep4
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 4 Cryptopals.SchoofPsi17FirstFourDoubleData.xyy = Cryptopals.SchoofPsi17FirstFourDoubleData.s := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFourDoubleStep4
