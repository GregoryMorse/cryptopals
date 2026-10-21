import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep22
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TenAddData.hz1 Cryptopals.SchoofPsi17ScalarData.eight.z = Cryptopals.SchoofPsi17TenAddData.z3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep22
