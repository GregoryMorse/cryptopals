import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TenAddData.s2 Cryptopals.SchoofPsi17TenAddData.s1 = Cryptopals.SchoofPsi17TenAddData.r := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep9
