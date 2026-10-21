import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep14
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TenAddData.rr Cryptopals.SchoofPsi17TenAddData.h3 = Cryptopals.SchoofPsi17TenAddData.rrH3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep14
