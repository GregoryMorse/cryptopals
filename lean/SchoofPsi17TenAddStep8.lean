import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep8
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TenAddData.u2 Cryptopals.SchoofPsi17TenAddData.u1 = Cryptopals.SchoofPsi17TenAddData.h := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep8
