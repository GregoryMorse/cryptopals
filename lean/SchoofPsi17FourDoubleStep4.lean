import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep4
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 4 Cryptopals.SchoofPsi17FourDoubleData.xyy = Cryptopals.SchoofPsi17FourDoubleData.s := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep4
