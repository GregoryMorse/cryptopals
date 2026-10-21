import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 2 Cryptopals.SchoofPsi17TenAddData.u1h2 = Cryptopals.SchoofPsi17TenAddData.twoU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep15
