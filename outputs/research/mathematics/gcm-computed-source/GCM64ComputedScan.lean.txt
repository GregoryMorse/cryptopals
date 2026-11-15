import GCM64ComputedWindow
import FiniteFirstAccepted

set_option autoImplicit false
set_option exponentiation.threshold 4096

/-! The actual counted first-accepted scan over the computed window.
Coverage supplies existence; signature injectivity makes every positive
index informative, including the first accepted index rather than just
some possibly later existential witness. -/
namespace Cryptopals.GCM64ComputedScan

open GCM64ComputedWindow GCM64SourceWindow SourceSelectedWindow64
open GCM64GrayScan GCM64HostGrayAccumulator GCM64PackedGrayWindow
open GCM64PackedSignatureEffect GCM64HostSignatureRows

theorem source_signature_zero {count : Nat} (rows : Fin count → GF128Bit.Word) :
    sourceRowSignature rows 0 = 0 := by
  rw [sourceRowSignature_eq_packedSignature]
  change (packedRows (residualRows rows) 0).toNat = 0
  rw [packedRows_zero]
  rfl

theorem positive_gray_nonzero (index : Nat) (positive : 0 < index)
    (cap : index ≤ 131071) : GCMGray.encode (BitVec.ofNat 17 index) ≠ 0 := by
  intro zero
  have decoded := congrArg BitVec.toNat (GCMGray.encode_kernel_zero _ zero)
  have within : index < 2 ^ 17 := by omega
  change index % 2 ^ 17 = 0 at decoded
  rw [Nat.mod_eq_of_lt within] at decoded
  omega

theorem positive_window_signature_nonzero {count free : Nat}
    (rows : Fin count → GF128Bit.Word) (vectors : Fin free → Nat)
    (enough : (returnedWindow rows vectors).length = 17)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (index : Nat) (positive : 0 < index) (cap : index ≤ 131071) :
    sourceRowSignature rows (hostNatTweak (selectedWindow rows vectors enough) index) ≠ 0 := by
  have within : index < 2 ^ 17 := by omega
  have emittedBound := host_nat_bounded (selectedWindow rows vectors enough)
    (selected_window_bounded rows vectors enough bounded) index
  have representation :
      (selectedTweak (packedBasis (selectedWindow rows vectors enough))
        (GCMGray.encode (BitVec.ofNat 17 index))).toNat =
      hostNatTweak (selectedWindow rows vectors enough) index := by
    rw [← host_nat_eq_selected _ index within, BitVec.toNat_ofNat,
      Nat.mod_eq_of_lt emittedBound]
  intro zero
  have same :
      sourceRowSignature rows
        (selectedTweak (packedBasis (selectedWindow rows vectors enough))
          (GCMGray.encode (BitVec.ofNat 17 index))).toNat =
      sourceRowSignature rows
        (selectedTweak (packedBasis (selectedWindow rows vectors enough)) 0).toNat := by
    rw [representation, selectedTweak_zero]
    change sourceRowSignature rows (hostNatTweak (selectedWindow rows vectors enough) index) =
      sourceRowSignature rows 0
    rw [source_signature_zero]
    exact zero
  have selectionZero := selected_window_integer_injective rows vectors enough same
  exact positive_gray_nonzero index positive cap selectionZero

def tweak {count : Nat} (rows : Fin count → GF128Bit.Word)
    (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (index : Nat) : Nat :=
  hostNatTweak (selectedWindow rows (kernelVectors rows)
    (computed_window_has_seventeen atLeastTwo rows independent)) index

def test {count : Nat} (rows : Fin count → GF128Bit.Word)
    (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (constraint : BitVec 2176 → BitVec 16) (index : Nat) : Bool :=
  decide (constraint (BitVec.ofNat 2176 (tweak rows atLeastTwo independent index)) = 0)

def scan {count : Nat} (rows : Fin count → GF128Bit.Word)
    (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (constraint : BitVec 2176 → BitVec 16) : FiniteFirstAccepted.Result :=
  FiniteFirstAccepted.search (test rows atLeastTwo independent constraint) 1 131071

theorem every_positive_tweak_informative {count : Nat}
    (rows : Fin count → GF128Bit.Word) (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (index : Nat) (positive : 0 < index) (cap : index ≤ 131071) :
    sourceRowSignature rows (tweak rows atLeastTwo independent index) ≠ 0 :=
  positive_window_signature_nonzero rows (kernelVectors rows)
    (computed_window_has_seventeen atLeastTwo rows independent)
    (computed_vectors_bounded rows) index positive cap

theorem scan_finds_first {count : Nat} (rows : Fin count → GF128Bit.Word)
    (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (constraint : BitVec 2176 → BitVec 16)
    (linear : ∀ left right, constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index, (scan rows atLeastTwo independent constraint).answer = some index := by
  obtain ⟨enough, index, positive, cap, _, _, accepted, _⟩ :=
    computed_selected_window_coverage atLeastTwo rows independent constraint linear
  have observed : test rows atLeastTwo independent constraint index = true := by
    simp only [test, decide_eq_true_eq]
    simpa only [tweak] using accepted
  exact FiniteFirstAccepted.finds_of_witness _ 1 131071 index (by omega) (by omega) observed

theorem computed_scan_correct {count : Nat} (rows : Fin count → GF128Bit.Word)
    (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (constraint : BitVec 2176 → BitVec 16)
    (linear : ∀ left right, constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index, (scan rows atLeastTwo independent constraint).answer = some index ∧
      0 < index ∧ index ≤ 131071 ∧
      constraint (BitVec.ofNat 2176 (tweak rows atLeastTwo independent index)) = 0 ∧
      sourceRowSignature rows (tweak rows atLeastTwo independent index) ≠ 0 ∧
      (scan rows atLeastTwo independent constraint).queries = index ∧
      (∀ earlier, 0 < earlier → earlier < index →
        test rows atLeastTwo independent constraint earlier = false) := by
  obtain ⟨index, result⟩ := scan_finds_first rows atLeastTwo independent constraint linear
  have sound := FiniteFirstAccepted.answer_sound _ 1 131071 index result
  have positive : 0 < index := by omega
  have cap : index ≤ 131071 := by omega
  have accepted : constraint (BitVec.ofNat 2176 (tweak rows atLeastTwo independent index)) = 0 := by
    simpa only [test, decide_eq_true_eq] using sound.2.2
  refine ⟨index, result, positive, cap, accepted,
    every_positive_tweak_informative rows atLeastTwo independent index positive cap, ?_, ?_⟩
  · have calls := FiniteFirstAccepted.some_query_count _ 1 131071 index result
    change (scan rows atLeastTwo independent constraint).queries = _ at calls
    omega
  · intro earlier earlierPositive before
    exact FiniteFirstAccepted.preceding_rejected _ 1 131071 index result earlier (by omega) before

theorem scan_query_cap {count : Nat} (rows : Fin count → GF128Bit.Word)
    (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => GF128Rabin.wordToField (rows index)))
    (constraint : BitVec 2176 → BitVec 16) :
    (scan rows atLeastTwo independent constraint).queries ≤ 131071 :=
  FiniteFirstAccepted.queries_le _ 1 131071

theorem source_signature_has_word_effect {count : Nat}
    (rows : Fin count → GF128Bit.Word) (value : Nat) (bounded : value < 2 ^ 2176)
    (nonzero : sourceRowSignature rows value ≠ 0) :
    ∃ output : Fin 16, ∃ candidate : Fin count,
      GCM64UniversalWordWindow.wordEffect
        (GCM64CandidateEffect.editsOfList (GCM64CandidateEffect.selectedBitsFromTweak value))
        (rows candidate) (highOutput output) = 1 := by
  have signatureNonzero : packedRows (residualRows rows) (BitVec.ofNat 2176 value) ≠ 0 := by
    intro zero
    apply nonzero
    rw [sourceRowSignature_eq_packedSignature]
    simp only [packedSignature, zero]
    rfl
  obtain ⟨row, one⟩ := packedRows_nonzero_has_row (residualRows rows) _ signatureNonzero
  let pair : Fin 16 × Fin count := finProdFinEquiv.symm row
  have rowEq : row = finProdFinEquiv pair := (finProdFinEquiv.apply_symm_apply row).symm
  rw [rowEq, residualRows_nested_index] at one
  have encoded : (BitVec.ofNat 2176 value).toNat = value := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]
  have effect := manualPackedDot_eq_dotZ
    (GCM64PackedDependency.candidateEquation (highOutput pair.1) (rows pair.2).toNat)
    (BitVec.ofNat 2176 value)
  rw [encoded, GCM64CandidateEffect.packed_tweak_manual_dot_effect] at effect
  exact ⟨pair.1, pair.2, effect.trans one⟩

end Cryptopals.GCM64ComputedScan
