import SchoofPsi17FirstTwoDoubleData

namespace Cryptopals.SchoofPsi17FirstTwoDoubleStep16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstTwoDoubleData.mx Cryptopals.SchoofPsi17FirstTwoDoubleData.eightYYYY = Cryptopals.SchoofPsi17FirstTwoDoubleData.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstTwoDoubleStep16
