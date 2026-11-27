import GCM64SparsePacketPolynomial64
import GCM64MemoizedRecovery64

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! The retained edit's 17 sparse block coefficients have zero visible
GHASH polynomial. A same-mask tag is therefore unchanged when the packet
hash difference is that polynomial. Concrete byte framing and the GHASH
list equality are still separate source-refinement obligations. -/
namespace Cryptopals.GCM64PacketProjection64

open GCM64MemoizedRecovery64 GCM64SparsePacketPolynomial64
open GF128Rabin GCM64SmallCandidateRank

def retainedEdits (actual : GF128Bit.Word) : Fin 17 → GF128Bit.Word :=
  GCM64CandidateEffect.editsOfList
    (GCM64CandidateEffect.selectedBitsFromTweak (result actual).lastEdit)

theorem retained_packet_polynomial_invisible (actual : GF128Bit.Word) :
    firstThirtyTwoCoordinates
      (packetPolynomial
        (fun power => wordToField (retainedEdits actual power))
        (wordToField actual)) = 0 := by
  have zero := (result_exact_and_bounded actual).2.2.2.2.2.2
  funext output
  have cell := congrFun zero output
  rw [GCM64RankRefinement.key_effect_word] at cell
  change firstThirtyTwoCoordinates
    (wordToField (GCMLengthExtension.sourceWordMap
      (retainedEdits actual) actual)) output = 0 at cell
  rw [source_word_map_eq_packet_polynomial] at cell
  exact cell

/-- This is the exact projected-tag equation once the concrete packet
hash difference has been identified with the sparse edit polynomial. -/
theorem retained_polynomial_preserves_projected_tag
    (actual : GF128Bit.Word) (mask baselineHash : GCMField) :
    firstThirtyTwoCoordinates
      (mask + (baselineHash + packetPolynomial
        (fun power => wordToField (retainedEdits actual power))
        (wordToField actual))) =
      firstThirtyTwoCoordinates (mask + baselineHash) := by
  rw [← add_assoc, firstThirtyTwoCoordinates_add,
    retained_packet_polynomial_invisible, add_zero]

end Cryptopals.GCM64PacketProjection64
