import SchoofPsi17FirstFiveAddData

namespace Cryptopals.SchoofPsi17FirstFiveAddStep21
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstFiveAddData.h Cryptopals.SchoofPsi17JacobianSource.first.z = Cryptopals.SchoofPsi17FirstFiveAddData.hz1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFiveAddStep21
