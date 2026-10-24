import SelectedPackedWindow
import GCM64SourceWindow

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! Compose the existing row-map selector with finite binary independence.
The family below is indexed directly from the returned list. Constraints
are arbitrary 16-bit linear maps; this module concerns only linear algebra,
packing and finite enumeration, with no oracle or probability premise. -/
namespace Cryptopals.SourceSelectedWindow64

open Cryptopals.GCM64SourceWindow
open Cryptopals.GCM64PackedSignatureEffect
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCM64GrayScan
open Cryptopals.GCM64HostGrayAccumulator
open Cryptopals.SelectedPackedWindow
open Cryptopals.PackedBinaryIndependence

theorem returned_window_eq_pairs {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat) :
    returnedWindow rows vectors =
      (selectedPairs (sourcePairs rows vectors)).map Prod.fst := rfl

theorem selected_pairs_length {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17) :
    (selectedPairs (sourcePairs rows vectors)).length = 17 := by
  simpa only [returned_window_eq_pairs, List.length_map] using enough

def selectedWindow {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17) : Fin 17 → Nat :=
  window (sourcePairs rows vectors) (selected_pairs_length rows vectors enough)

theorem selected_window_get {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17) (index : Fin 17) :
    selectedWindow rows vectors enough index =
      (returnedWindow rows vectors).get
        ⟨index.val, by rw [enough]; exact index.isLt⟩ := by
  simp only [selectedWindow, window, pairAt, returned_window_eq_pairs,
    List.get_eq_getElem, List.getElem_map]

theorem source_pairs_signature {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat) :
    ∀ pair ∈ sourcePairs rows vectors,
      pair.2 = (packedRows
        (Cryptopals.GCM64HostSignatureRows.residualRows rows)
        (BitVec.ofNat 2176 pair.1)).toNat := by
  intro pair member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  exact sourceRowSignature_eq_packedSignature rows (vectors index)

theorem source_pairs_bounded {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (bounded : ∀ index, vectors index < 2 ^ 2176) :
    ∀ pair ∈ sourcePairs rows vectors, pair.1 < 2 ^ 2176 := by
  intro pair member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  exact bounded index

theorem selected_window_bounded {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17)
    (bounded : ∀ index, vectors index < 2 ^ 2176) :
    ∀ index, selectedWindow rows vectors enough index < 2 ^ 2176 := by
  exact window_bounded _ _ (source_pairs_bounded rows vectors bounded)

theorem selected_window_signature_independent {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17) :
    LinearIndependent (ZMod 2) (fun index =>
      bits (packedRows (Cryptopals.GCM64HostSignatureRows.residualRows rows)
        (BitVec.ofNat 2176 (selectedWindow rows vectors enough index)))) := by
  exact window_signature_independent _ _ _ (source_pairs_signature rows vectors)

theorem selected_window_packed_injective {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17) :
    Function.Injective (fun selection : BitVec 17 =>
      packedRows (Cryptopals.GCM64HostSignatureRows.residualRows rows)
        (selectedTweak (packedBasis (selectedWindow rows vectors enough)) selection)) := by
  exact independent_signature_injective _ _ (packedRows_xor _)
    (packedRows_zero _) (selected_window_signature_independent rows vectors enough)

theorem source_signature_bitvec {count : Nat}
    (rows : Fin count → GF128Bit.Word) (vector : BitVec 2176) :
    sourceRowSignature rows vector.toNat =
      (packedRows (Cryptopals.GCM64HostSignatureRows.residualRows rows) vector).toNat := by
  rw [sourceRowSignature_eq_packedSignature]
  have encoded : BitVec.ofNat 2176 vector.toNat = vector := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (BitVec.isLt vector)]
  change (packedRows _ (BitVec.ofNat 2176 vector.toNat)).toNat = _
  rw [encoded]

theorem selected_window_integer_injective {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17) :
    Function.Injective (fun selection : BitVec 17 =>
      sourceRowSignature rows
        (selectedTweak (packedBasis (selectedWindow rows vectors enough)) selection).toNat) := by
  intro left right same
  dsimp only at same
  rw [source_signature_bitvec, source_signature_bitvec] at same
  exact selected_window_packed_injective rows vectors enough
    (BitVec.eq_of_toNat_eq same)

theorem selected_window_gray_coverage {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17)
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right,
      constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      let selected := selectedTweak
        (packedBasis (selectedWindow rows vectors enough))
        (Cryptopals.GCMGray.encode (BitVec.ofNat 17 index))
      constraint selected = 0 ∧ sourceRowSignature rows selected.toNat ≠ 0 := by
  obtain ⟨index, positive, cap, zero, distinguishable⟩ :=
    independent_window_gray_coverage _ constraint constraintXor _
      (packedRows_xor _) (packedRows_zero _)
      (selected_window_signature_independent rows vectors enough)
  refine ⟨index, positive, cap, zero, ?_⟩
  rw [source_signature_bitvec]
  intro zeroValue
  apply distinguishable
  apply BitVec.eq_of_toNat_eq
  exact zeroValue

theorem selected_window_integer_accumulator_coverage {count freeCount : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin freeCount → Nat)
    (enough : (returnedWindow rows vectors).length = 17)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right,
      constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      0 < hostNatTweak (selectedWindow rows vectors enough) index ∧
      hostNatTweak (selectedWindow rows vectors enough) index < 2 ^ 2176 ∧
      constraint (BitVec.ofNat 2176
        (hostNatTweak (selectedWindow rows vectors enough) index)) = 0 ∧
      sourceRowSignature rows
        (hostNatTweak (selectedWindow rows vectors enough) index) ≠ 0 := by
  obtain ⟨index, positive, cap, nonzero, within, zero, distinguishable⟩ :=
    window_accumulator_coverage (sourcePairs rows vectors)
      (selected_pairs_length rows vectors enough)
      (source_pairs_bounded rows vectors bounded)
      (packedRows (Cryptopals.GCM64HostSignatureRows.residualRows rows))
      (source_pairs_signature rows vectors) (packedRows_xor _)
      (packedRows_zero _) constraint constraintXor
  refine ⟨index, positive, cap, nonzero, within, zero, ?_⟩
  have decoded :
      (BitVec.ofNat 2176
        (hostNatTweak (selectedWindow rows vectors enough) index)).toNat =
      hostNatTweak (selectedWindow rows vectors enough) index := by
    have boundedValue :
        hostNatTweak (selectedWindow rows vectors enough) index < 2 ^ 2176 := within
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt boundedValue]
  rw [← decoded, source_signature_bitvec]
  intro zeroValue
  apply distinguishable
  apply BitVec.eq_of_toNat_eq
  exact zeroValue

/-- A complete bounded kernel-basis certificate supplies the window-size
guard itself. The enumerated vectors are still exactly the first seventeen
returned by the paired selector, not a replacement existential family. -/
theorem complete_selected_window {count freeCount : Nat}
    (atLeastTwo : 2 ≤ count)
    (rows : Fin count → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => Cryptopals.GF128Rabin.wordToField (rows index)))
    (vectors : Fin freeCount → Nat) (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (Cryptopals.GCM64HostSignatureRows.forcedRows rows row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (Cryptopals.GCM64RrefNullspace.rowMap
        (Cryptopals.GCM64PackedBasisCertificate.unpackRows
          (Cryptopals.GCM64HostSignatureRows.forcedRows rows)))) + freeCount = 2176)
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right,
      constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ enough : (returnedWindow rows vectors).length = 17,
      ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
        0 < hostNatTweak (selectedWindow rows vectors enough) index ∧
        hostNatTweak (selectedWindow rows vectors enough) index < 2 ^ 2176 ∧
        constraint (BitVec.ofNat 2176
          (hostNatTweak (selectedWindow rows vectors enough) index)) = 0 ∧
        sourceRowSignature rows
          (hostNatTweak (selectedWindow rows vectors enough) index) ≠ 0 := by
  have enough := returned_window_has_seventeen atLeastTwo rows independent
    vectors freeColumns bounded annihilates identity dimension
  exact ⟨enough, selected_window_integer_accumulator_coverage rows vectors enough
    bounded constraint constraintXor⟩

end Cryptopals.SourceSelectedWindow64
