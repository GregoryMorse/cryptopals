import SchoofPsi17FirstDoubleData

namespace Cryptopals.SchoofPsi17FirstDoubleStep12
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstDoubleData.mm Cryptopals.SchoofPsi17FirstDoubleData.twoS = Cryptopals.SchoofPsi17FirstDoubleData.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstDoubleStep12
