import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep18
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TotalAddData.r Cryptopals.SchoofPsi17TotalAddData.u1h2X3 = Cryptopals.SchoofPsi17TotalAddData.rtimes := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep18
