import GCM64PackedSignatureEffect
import GCM64UniversalCertifiedSelector

set_option autoImplicit false

/-! Source-shaped fallback completeness on bounded integer signatures. The
remaining literal host step is to identify `_xor_selected` and the C#
BigInteger bit scan with `packedSignature` for each certified basis tweak. -/
namespace Cryptopals.GCM64PackedCertifiedSelector

open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64PackedSignatureEffect
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GF128Rabin

theorem packed_fallback_finds_seventeen {candidateCount freeCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (forcedRows candidates row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows (forcedRows candidates)))) +
        freeCount = 2176) :
    17 ≤ (packedGreedy ∅ {0}
      (List.ofFn (fun index : Fin freeCount =>
        packedSignature candidates (vectors index)))).card := by
  let signatures : List Nat := List.ofFn
    (fun index : Fin freeCount => packedSignature candidates (vectors index))
  have signatureBounds : ∀ value ∈ signatures,
      value < 2 ^ (16 * candidateCount) := by
    intro value member
    obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
    exact packedSignature_bounded candidates (vectors index)
  have imageEq : signatures.map (unpackBits (16 * candidateCount)) =
      (List.ofFn (fun index : Fin freeCount => unpack (vectors index))).map
        (residualEffect candidates) := by
    have fnEq :
        (fun index : Fin freeCount =>
          unpackBits (16 * candidateCount)
            (packedSignature candidates (vectors index))) =
        (fun index : Fin freeCount =>
          residualEffect candidates (unpack (vectors index))) := by
      funext index
      exact unpackBits_packedSignature candidates (vectors index)
        (bounded index)
    simpa only [signatures, List.map_ofFn, Function.comp_def] using
      congrArg List.ofFn fnEq
  apply packedGreedy_finds_seventeen (16 * candidateCount)
    signatures signatureBounds
  rw [imageEq]
  exact Cryptopals.GCM64UniversalCertifiedSelector.certified_fallback_finds_seventeen
    atLeastTwo candidates independent vectors freeColumns bounded
    annihilates identity dimension

theorem source_row_fallback_finds_seventeen {candidateCount freeCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (forcedRows candidates row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows (forcedRows candidates)))) +
        freeCount = 2176) :
    17 ≤ (packedGreedy ∅ {0}
      (List.ofFn (fun index : Fin freeCount =>
        sourceRowSignature candidates (vectors index)))).card := by
  simpa only [sourceRowSignature_eq_packedSignature] using
    packed_fallback_finds_seventeen atLeastTwo candidates independent vectors
      freeColumns bounded annihilates identity dimension

end Cryptopals.GCM64PackedCertifiedSelector
