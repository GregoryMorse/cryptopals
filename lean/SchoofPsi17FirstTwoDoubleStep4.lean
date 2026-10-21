import SchoofPsi17FirstTwoDoubleData

namespace Cryptopals.SchoofPsi17FirstTwoDoubleStep4
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 4 Cryptopals.SchoofPsi17FirstTwoDoubleData.xyy = Cryptopals.SchoofPsi17FirstTwoDoubleData.s := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstTwoDoubleStep4
