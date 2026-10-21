import SchoofPsi17FirstTwoDoubleData

namespace Cryptopals.SchoofPsi17FirstTwoDoubleStep15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 8 Cryptopals.SchoofPsi17FirstTwoDoubleData.yyyy = Cryptopals.SchoofPsi17FirstTwoDoubleData.eightYYYY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstTwoDoubleStep15
