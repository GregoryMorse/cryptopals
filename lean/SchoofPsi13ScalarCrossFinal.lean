import SchoofPsi13ScalarCrossSixZSq
import SchoofPsi13ScalarCrossSevenZSq
import SchoofPsi13ScalarCrossLeft
import SchoofPsi13ScalarCrossRight

namespace Cryptopals.SchoofPsi13ScalarCrossFinal
open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofPsi13ScalarCrossData

theorem checked :
    pairMul six.x (pairMul seven.z seven.z) =
      pairMul seven.x (pairMul six.z six.z) := by
  rw [Cryptopals.SchoofPsi13ScalarCrossSixZSq.checked,
    Cryptopals.SchoofPsi13ScalarCrossSevenZSq.checked,
    Cryptopals.SchoofPsi13ScalarCrossLeft.checked,
    Cryptopals.SchoofPsi13ScalarCrossRight.checked]
  rfl

end Cryptopals.SchoofPsi13ScalarCrossFinal
