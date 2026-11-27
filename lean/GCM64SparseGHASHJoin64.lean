import GCM64GHASHListPolynomial64
import GCM64PacketProjection64

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! Instantiate the manual GHASH recurrence on the retained edit's sparse
message-plus-length block list. The concrete Python/C# byte edit layout
must still be shown to encode this field list. -/
namespace Cryptopals.GCM64SparseGHASHJoin64

open GF128Rabin GCM64SmallCandidateRank
open GCM64SparsePacketPolynomial64 GCM64GHASHListPolynomial64
open GCM64PacketProjection64

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

noncomputable def retainedDeltaBlocks (actual : GF128Bit.Word) : List GCMField :=
  List.ofFn (sparseDelta
    (fun power => wordToField (retainedEdits actual power)))

theorem retained_delta_blocks_length (actual : GF128Bit.Word) :
    (retainedDeltaBlocks actual).length =
      TruncatedGCM.messageBlocks + 1 := by
  exact List.length_ofFn

theorem retained_sparse_ghash_invisible (actual : GF128Bit.Word) :
    firstThirtyTwoCoordinates
      (TruncatedGCM.ghash (wordToField actual)
        (retainedDeltaBlocks actual)) = 0 := by
  rw [retainedDeltaBlocks, sparse_ghash_eq_packet_polynomial]
  exact retained_packet_polynomial_invisible actual

theorem retained_sparse_ghash_preserves_tag
    (actual : GF128Bit.Word) (mask baselineHash : GCMField) :
    firstThirtyTwoCoordinates
      (mask + (baselineHash + TruncatedGCM.ghash
        (wordToField actual) (retainedDeltaBlocks actual))) =
      firstThirtyTwoCoordinates (mask + baselineHash) := by
  rw [retainedDeltaBlocks, sparse_ghash_eq_packet_polynomial]
  exact retained_polynomial_preserves_projected_tag actual mask baselineHash

end Cryptopals.GCM64SparseGHASHJoin64
