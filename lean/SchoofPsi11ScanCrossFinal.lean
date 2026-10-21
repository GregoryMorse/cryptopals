import SchoofPsi11ScanCross
import SchoofPsi11ScanCandidateZ2
import SchoofPsi11ScanTargetZ3
import SchoofPsi11ScanCandidateZ3
import SchoofPsi11ScanXLeft
import SchoofPsi11ScanXRight
import SchoofPsi11ScanYLeftCompose
import SchoofPsi11ScanYRight
import SchoofPsi11ScanEqual

/-! Kernel-checked equality of the proposed trace-three projective
    representatives in the entire Ψ₁₁ quotient ring. -/
namespace Cryptopals.SchoofPsi11ScanCrossFinal

open Cryptopals.SchoofPsi11ScanData

theorem checked_projective_cross_products :
    Cryptopals.SchoofPsi11FastPair.pairMul targetX
      (Cryptopals.SchoofPsi11FastPair.pairMul candidateZ candidateZ) =
      Cryptopals.SchoofPsi11FastPair.pairMul candidateX
        (Cryptopals.SchoofPsi11FastPair.pairMul targetZ targetZ) ∧
    Cryptopals.SchoofPsi11FastPair.pairMul targetY
      (Cryptopals.SchoofPsi11FastPair.pairMul candidateZ
        (Cryptopals.SchoofPsi11FastPair.pairMul candidateZ candidateZ)) =
      Cryptopals.SchoofPsi11FastPair.pairMul candidateY
        (Cryptopals.SchoofPsi11FastPair.pairMul targetZ
          (Cryptopals.SchoofPsi11FastPair.pairMul targetZ targetZ)) := by
  constructor
  · rw [Cryptopals.SchoofPsi11ScanCandidateZ2.checked,
      Cryptopals.SchoofPsi11ScanCross.target_z_squared,
      Cryptopals.SchoofPsi11ScanXLeft.checked,
      Cryptopals.SchoofPsi11ScanXRight.checked]
    exact Cryptopals.SchoofPsi11ScanEqual.projective_cross_products.1
  · rw [Cryptopals.SchoofPsi11ScanCandidateZ2.checked,
      Cryptopals.SchoofPsi11ScanCandidateZ3.checked,
      Cryptopals.SchoofPsi11ScanCross.target_z_squared,
      Cryptopals.SchoofPsi11ScanTargetZ3.checked,
      Cryptopals.SchoofPsi11ScanYLeftCompose.checked,
      Cryptopals.SchoofPsi11ScanYRight.checked]
    exact Cryptopals.SchoofPsi11ScanEqual.projective_cross_products.2

end Cryptopals.SchoofPsi11ScanCrossFinal
