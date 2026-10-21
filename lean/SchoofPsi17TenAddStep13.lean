import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep13
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TenAddData.r Cryptopals.SchoofPsi17TenAddData.r = Cryptopals.SchoofPsi17TenAddData.rr := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep13
