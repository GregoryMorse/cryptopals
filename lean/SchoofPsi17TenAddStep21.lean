import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep21
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TenAddData.h Cryptopals.SchoofPsi17ScalarData.two.z = Cryptopals.SchoofPsi17TenAddData.hz1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep21
