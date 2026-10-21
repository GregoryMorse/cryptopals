import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TenAddData.h Cryptopals.SchoofPsi17TenAddData.h2 = Cryptopals.SchoofPsi17TenAddData.h3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep11
