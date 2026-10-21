import SchoofPsi17FirstFiveAddData

namespace Cryptopals.SchoofPsi17FirstFiveAddStep8
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstFiveAddData.u2 Cryptopals.SchoofPsi17FirstFiveAddData.u1 = Cryptopals.SchoofPsi17FirstFiveAddData.h := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFiveAddStep8
