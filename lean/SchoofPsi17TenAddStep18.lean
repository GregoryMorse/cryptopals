import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep18
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TenAddData.r Cryptopals.SchoofPsi17TenAddData.u1h2X3 = Cryptopals.SchoofPsi17TenAddData.rtimes := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep18
