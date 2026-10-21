import SchoofPsi17FirstFiveAddData

namespace Cryptopals.SchoofPsi17FirstFiveAddStep6
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17JacobianSource.first.y Cryptopals.SchoofPsi17FirstFiveAddData.z2cube = Cryptopals.SchoofPsi17FirstFiveAddData.s1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFiveAddStep6
