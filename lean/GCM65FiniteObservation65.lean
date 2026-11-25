import GCM65CompleteComposition
import GCM64PackedBoolean64

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

namespace Cryptopals.GCM65FiniteObservation65

open GF128Rabin GCM65CompleteComposition

/-- A finite Boolean observation of the affine residual's low thirty-two bits. -/
def affineObservation (actual : GF128Bit.Word) (edit : Nat) : Bool :=
  decide ((affineResidual actual edit).setWidth 32 = 0)

theorem affine_correct (actual : GF128Bit.Word) :
    AffineCorrect actual (affineObservation actual) := by
  intro edit _
  simp only [affineObservation, decide_eq_true_eq]

/-- The checked finite controller returns a valid selection on every word,
    including words for which the affine branch is rejected. -/
theorem two_branch_recovers (actual : GF128Bit.Word) :
    ∃ selection,
      (solve (affineObservation actual)
        (GCM64PackedBoolean64.packedObservation actual)).answer = some selection ∧
      Valid actual (GCM64PackedBoolean64.packedObservation actual) selection :=
  solve_correct actual (affineObservation actual)
    (GCM64PackedBoolean64.packedObservation actual)
    (GCM64PackedBoolean64.packed_correct actual) (affine_correct actual)

/-- The affine check and final fallback check add exactly two observations. -/
theorem two_branch_query_count (actual : GF128Bit.Word) :
    (solve (affineObservation actual)
      (GCM64PackedBoolean64.packedObservation actual)).queries =
        (GCM64OptimizedController.recover
          (GCM64PackedBoolean64.packedObservation actual)).queries + 2 :=
  solve_query_count (affineObservation actual)
    (GCM64PackedBoolean64.packedObservation actual)

theorem two_branch_query_cap (actual : GF128Bit.Word) :
    (solve (affineObservation actual)
      (GCM64PackedBoolean64.packedObservation actual)).queries ≤ 16646020 :=
  solve_query_cap (affineObservation actual)
    (GCM64PackedBoolean64.packedObservation actual)

/-- Wrong output and no output are absent in the finite two-branch model. -/
theorem two_branch_bad_event_empty :
    {actual : GF128Bit.Word |
      Bad actual (affineObservation actual)
        (GCM64PackedBoolean64.packedObservation actual)} = ∅ :=
  whole_bad_event_empty affineObservation GCM64PackedBoolean64.packedObservation
    (fun actual => GCM64PackedBoolean64.packed_correct actual)
    (fun actual => affine_correct actual)

end Cryptopals.GCM65FiniteObservation65
