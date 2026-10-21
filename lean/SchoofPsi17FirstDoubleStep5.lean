import SchoofPsi17FirstDoubleData

namespace Cryptopals.SchoofPsi17FirstDoubleStep5
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17JacobianSource.first.z Cryptopals.SchoofPsi17JacobianSource.first.z = Cryptopals.SchoofPsi17FirstDoubleData.z2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstDoubleStep5
