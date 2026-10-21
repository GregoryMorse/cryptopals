import SchoofPsi17FirstDoubleData

namespace Cryptopals.SchoofPsi17FirstDoubleStep13
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstDoubleData.s Cryptopals.SchoofPsi17FirstDoubleData.x3 = Cryptopals.SchoofPsi17FirstDoubleData.sx3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstDoubleStep13
