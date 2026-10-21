import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep7
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.eight.y Cryptopals.SchoofPsi17TenAddData.z1cube = Cryptopals.SchoofPsi17TenAddData.s2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep7
