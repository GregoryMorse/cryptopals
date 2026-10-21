import SchoofPsi17FirstThirteenAddData

namespace Cryptopals.SchoofPsi17FirstThirteenAddStep13
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstThirteenAddData.r Cryptopals.SchoofPsi17FirstThirteenAddData.r = Cryptopals.SchoofPsi17FirstThirteenAddData.rr := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstThirteenAddStep13
