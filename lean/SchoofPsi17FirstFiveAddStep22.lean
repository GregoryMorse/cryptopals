import SchoofPsi17FirstFiveAddData

namespace Cryptopals.SchoofPsi17FirstFiveAddStep22
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstFiveAddData.hz1 Cryptopals.SchoofPsi17ScalarData.firstFour.z = Cryptopals.SchoofPsi17FirstFiveAddData.z3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstFiveAddStep22
