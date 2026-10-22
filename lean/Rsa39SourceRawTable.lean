import Rsa39ByteChunks
import Rsa39ByteFoldEquiv

/-!
The manual Challenge 39 sampler's concrete byte cursor, 256 equal-width
draws, and big-endian fold compose to one explicit finite equivalence from
consecutive OS bytes to the raw-word table used in the probability count.
-/

namespace Cryptopals.Rsa39SourceRawTable

open Cryptopals.Rsa39ByteChunks
open Cryptopals.Rsa39ByteFoldEquiv
open MeasureTheory ProbabilityTheory

def sourceRawTableEquiv (offset width : Nat) :
    (Finset.Ico offset (offset + 256 * width) → Fin 256) ≃
      (Fin 256 → Fin (256^width)) :=
  (byteChunkEquiv offset width).trans (wordTableEquiv width)

theorem sourceRawTableEquiv_apply (offset width : Nat)
    (bytes : Finset.Ico offset (offset + 256 * width) → Fin 256)
    (attempt : Fin 256) :
    (sourceRawTableEquiv offset width bytes attempt).val =
      foldFinBytes (byteChunkEquiv offset width bytes attempt) := by
  change (bigEndianEquiv width
    (byteChunkEquiv offset width bytes attempt)).val = _
  exact (foldFinBytes_eq_bigEndianEquiv width _).symm

theorem uniform_source_raw_table_event (offset width : Nat)
    (event : Finset (Fin 256 → Fin (256^width)))
    [MeasurableSpace
      (Finset.Ico offset (offset + 256 * width) → Fin 256)]
    [MeasurableSingletonClass
      (Finset.Ico offset (offset + 256 * width) → Fin 256)]
    [MeasurableSpace (Fin 256 → Fin (256^width))]
    [MeasurableSingletonClass (Fin 256 → Fin (256^width))] :
    uniformOn (Set.univ : Set
      (Finset.Ico offset (offset + 256 * width) → Fin 256))
      {bytes | sourceRawTableEquiv offset width bytes ∈ event} =
    uniformOn (Set.univ : Set (Fin 256 → Fin (256^width)))
      (event : Set _) :=
  uniform_equiv_event (sourceRawTableEquiv offset width) event

end Cryptopals.Rsa39SourceRawTable
