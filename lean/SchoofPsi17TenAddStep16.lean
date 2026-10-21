import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TenAddData.rrH3 Cryptopals.SchoofPsi17TenAddData.twoU1H2 = Cryptopals.SchoofPsi17TenAddData.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep16
