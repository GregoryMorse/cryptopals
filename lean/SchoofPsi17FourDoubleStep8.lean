import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep8
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 3 Cryptopals.SchoofPsi17FourDoubleData.xx = Cryptopals.SchoofPsi17FourDoubleData.threeXX := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep8
