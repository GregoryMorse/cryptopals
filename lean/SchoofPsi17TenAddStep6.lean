import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep6
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.two.y Cryptopals.SchoofPsi17TenAddData.z2cube = Cryptopals.SchoofPsi17TenAddData.s1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep6
