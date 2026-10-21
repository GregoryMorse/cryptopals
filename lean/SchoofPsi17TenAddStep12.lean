import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep12
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TenAddData.u1 Cryptopals.SchoofPsi17TenAddData.h2 = Cryptopals.SchoofPsi17TenAddData.u1h2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep12
