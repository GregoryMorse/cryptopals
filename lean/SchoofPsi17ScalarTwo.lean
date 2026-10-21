import SchoofPsi17ScalarData

/-! A kernel-checked Psi-17 source scalar operation. -/
namespace Cryptopals.SchoofPsi17ScalarTwo
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.sourceDouble Cryptopals.SchoofPsi17JacobianSource.curveA Cryptopals.SchoofPsi17JacobianSource.origin = Cryptopals.SchoofPsi17ScalarData.two := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>
    decide +kernel

end Cryptopals.SchoofPsi17ScalarTwo
