import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FourDoubleData.mx Cryptopals.SchoofPsi17FourDoubleData.eightYYYY = Cryptopals.SchoofPsi17FourDoubleData.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep16
