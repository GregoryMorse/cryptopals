import GCM64GrayScan
import GCM64PackedEdit

/-! Transport the existing packed 17-edit identity minor to the exact
BitVec Gray-scan interface. -/
namespace Cryptopals.GCM64PackedGrayWindow

set_option exponentiation.threshold 4096
set_option maxRecDepth 10000

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64PackedEdit
open Cryptopals.GCM64GrayScan
open Cryptopals.GCMGray
open Cryptopals.GCM64UniversalWordWindow
open Cryptopals.GCM64SourceProgress
open Cryptopals.GF128Rabin

def dotZ (row : Nat) (vector : BitVec 2176) : ZMod 2 :=
  ∑ bit : Fin 2176,
    ((row.testBit bit.val && vector.getLsbD bit.val).toNat : ZMod 2)

theorem manualPackedDot_eq_dotZ (row : Nat) (vector : BitVec 2176) :
    ((manualPackedDot 2176 row vector.toNat : Nat) : ZMod 2) =
      dotZ row vector := by
  rw [manualPackedDot_eq_bit_sum, ZMod.natCast_mod, Nat.cast_sum]
  unfold dotZ
  rw [Finset.sum_fin_eq_sum_range]
  apply Finset.sum_congr rfl
  intro bit member
  have inside : bit < 2176 := Finset.mem_range.mp member
  simp [BitVec.testBit_toNat, inside]

private theorem bool_and_xor_cast (mask left right : Bool) :
    (((mask && (left ^^ right)).toNat : Nat) : ZMod 2) =
      (((mask && left).toNat : Nat) : ZMod 2) +
      (((mask && right).toNat : Nat) : ZMod 2) := by
  cases mask <;> cases left <;> cases right <;> decide

theorem dotZ_xor (row : Nat) (left right : BitVec 2176) :
    dotZ row (left ^^^ right) = dotZ row left + dotZ row right := by
  unfold dotZ
  simp only [BitVec.getLsbD_xor, ← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro bit _
  exact bool_and_xor_cast _ _ _

theorem dotZ_zero (row : Nat) : dotZ row 0 = 0 := by
  simp [dotZ]

def packedRows {count : Nat} (rows : Fin count → Nat)
    (vector : BitVec 2176) : BitVec count :=
  BitVec.ofNat count
    (packBooleanRow (fun index => decide (dotZ (rows index) vector = 1)))

theorem packedRows_bit {count : Nat} (rows : Fin count → Nat)
    (vector : BitVec 2176) (index : Fin count) :
    (packedRows rows vector).getLsbD index.val =
      decide (dotZ (rows index) vector = 1) := by
  simp only [packedRows, BitVec.getLsbD_ofNat]
  rw [packBooleanRow_testBit]
  simp

private theorem zmod2_decide_add (left right : ZMod 2) :
    decide (left + right = 1) =
      (decide (left = 1) ^^ decide (right = 1)) := by
  fin_cases left <;> fin_cases right <;> decide

private theorem zmod2_zero_of_ne_one (value : ZMod 2)
    (notOne : value ≠ 1) : value = 0 := by
  fin_cases value
  · rfl
  · exact (notOne rfl).elim

theorem packedRows_xor {count : Nat} (rows : Fin count → Nat)
    (left right : BitVec 2176) :
    packedRows rows (left ^^^ right) =
      packedRows rows left ^^^ packedRows rows right := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let index : Fin count := ⟨position, inside⟩
  change (packedRows rows (left ^^^ right)).getLsbD index.val =
    (packedRows rows left ^^^ packedRows rows right).getLsbD index.val
  rw [packedRows_bit, BitVec.getLsbD_xor,
    packedRows_bit, packedRows_bit, dotZ_xor]
  exact zmod2_decide_add _ _

theorem packedRows_zero {count : Nat} (rows : Fin count → Nat) :
    packedRows rows 0 = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let index : Fin count := ⟨position, inside⟩
  change (packedRows rows (0 : BitVec 2176)).getLsbD index.val =
    (0 : BitVec count).getLsbD index.val
  rw [packedRows_bit, dotZ_zero]
  simp

theorem packed_identity_minor {candidateCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (tweaks : Fin 17 → Nat)
    (bounded : ∀ choice : Fin 17, tweaks choice < 2 ^ 2176)
    (slots : Fin 17 → Fin candidateCount × Fin 32)
    (identity : ∀ choice other : Fin 17,
      ((manualPackedDot 2176
        (candidateEquation (slots other).2
          (candidates (slots other).1).toNat)
        (tweaks choice) : Nat) : ZMod 2) =
          if choice = other then 1 else 0)
    (choice : Fin 17) :
    packedRows
      (fun other => candidateEquation (slots other).2
        (candidates (slots other).1).toNat)
      (BitVec.ofNat 2176 (tweaks choice)) =
        (1 : BitVec 17) <<< choice.val := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let other : Fin 17 := ⟨position, inside⟩
  change (packedRows
    (fun other => candidateEquation (slots other).2
      (candidates (slots other).1).toNat)
    (BitVec.ofNat 2176 (tweaks choice))).getLsbD other.val =
      (((1 : BitVec 17) <<< choice.val).getLsbD other.val)
  rw [packedRows_bit, onehot_bit]
  have actual :
      dotZ (candidateEquation (slots other).2
          (candidates (slots other).1).toNat)
        (BitVec.ofNat 2176 (tweaks choice)) =
          if choice = other then 1 else 0 := by
    rw [← manualPackedDot_eq_dotZ]
    have value : (BitVec.ofNat 2176 (tweaks choice)).toNat =
        tweaks choice := by
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (bounded choice)]
    rw [value]
    exact identity choice other
  rw [actual]
  by_cases same : choice = other <;> simp [same, eq_comm]

theorem packed_basis_zero {count : Nat}
    (rows : Fin count → Nat)
    (tweaks : Fin 17 → Nat)
    (bounded : ∀ choice : Fin 17, tweaks choice < 2 ^ 2176)
    (zeroRows : ∀ choice : Fin 17, ∀ row : Fin count,
      ((manualPackedDot 2176 (rows row) (tweaks choice) : Nat) : ZMod 2) = 0)
    (choice : Fin 17) :
    packedRows rows (BitVec.ofNat 2176 (tweaks choice)) = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let row : Fin count := ⟨position, inside⟩
  change (packedRows rows (BitVec.ofNat 2176 (tweaks choice))).getLsbD
    row.val = (0 : BitVec count).getLsbD row.val
  rw [packedRows_bit]
  have value : (BitVec.ofNat 2176 (tweaks choice)).toNat =
      tweaks choice := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (bounded choice)]
  have dotZero : dotZ (rows row) (BitVec.ofNat 2176 (tweaks choice)) = 0 := by
    rw [← manualPackedDot_eq_dotZ, value]
    exact zeroRows choice row
  simp [dotZero]

def packedBasis (tweaks : Fin 17 → Nat) : Fin 17 → BitVec 2176 :=
  fun choice => BitVec.ofNat 2176 (tweaks choice)

def lowIndex (row : Fin 16) : Fin 32 := ⟨row.val, by omega⟩

def highIndex (row : Fin 16) : Fin 32 :=
  ⟨row.val + 16, by omega⟩

def forcedRows (actual : GF128Bit.Word) : Fin 16 → Nat :=
  fun row => candidateEquation (lowIndex row) actual.toNat

def residualRows (actual : GF128Bit.Word) : Fin 16 → Nat :=
  fun row => candidateEquation (highIndex row) actual.toNat

def fullRows (actual : GF128Bit.Word) : Fin 32 → Nat :=
  fun row => candidateEquation row actual.toNat

theorem full_tag_zero_of_halves (actual : GF128Bit.Word)
    (vector : BitVec 2176)
    (low : packedRows (forcedRows actual) vector = 0)
    (high : packedRows (residualRows actual) vector = 0) :
    packedRows (fullRows actual) vector = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let row : Fin 32 := ⟨position, inside⟩
  change (packedRows (fullRows actual) vector).getLsbD row.val =
    (0 : BitVec 32).getLsbD row.val
  rw [packedRows_bit]
  by_cases lowPosition : position < 16
  · let half : Fin 16 := ⟨position, lowPosition⟩
    have sameRow : lowIndex half = row := Fin.ext rfl
    have atHalf := congrArg
      (fun word : BitVec 16 => word.getLsbD half.val) low
    rw [packedRows_bit] at atHalf
    change decide (dotZ (candidateEquation (lowIndex half) actual.toNat)
      vector = 1) = (0 : BitVec 16).getLsbD half.val at atHalf
    rw [sameRow] at atHalf
    have notOne : dotZ (candidateEquation row actual.toNat) vector ≠ 1 := by
      simpa using atHalf
    simp [fullRows, notOne]
  · let half : Fin 16 := ⟨position - 16, by omega⟩
    have sameRow : highIndex half = row := by
      apply Fin.ext
      dsimp [highIndex, half, row]
      omega
    have atHalf := congrArg
      (fun word : BitVec 16 => word.getLsbD half.val) high
    rw [packedRows_bit] at atHalf
    change decide (dotZ (candidateEquation (highIndex half) actual.toNat)
      vector = 1) = (0 : BitVec 16).getLsbD half.val at atHalf
    rw [sameRow] at atHalf
    have notOne : dotZ (candidateEquation row actual.toNat) vector ≠ 1 := by
      simpa using atHalf
    simp [fullRows, notOne]

def publicRows {candidateCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (slots : Fin 17 → Fin candidateCount × Fin 32) : Fin 17 → Nat :=
  fun row => candidateEquation (slots row).2
    (candidates (slots row).1).toNat

/-- A nonzero packed signature exposes a concrete nonzero source row. -/
theorem packedRows_nonzero_has_row {count : Nat}
    (rows : Fin count → Nat) (vector : BitVec 2176)
    (nonzero : packedRows rows vector ≠ 0) :
    ∃ row : Fin count, dotZ (rows row) vector = 1 := by
  by_contra missing
  have allZero : ∀ row : Fin count, dotZ (rows row) vector ≠ 1 := by
    intro row one
    exact missing ⟨row, one⟩
  have packedZero : packedRows rows vector = 0 := by
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro position inside
    let row : Fin count := ⟨position, inside⟩
    change (packedRows rows vector).getLsbD row.val =
      (0 : BitVec count).getLsbD row.val
    rw [packedRows_bit]
    simp [allZero row]
  exact nonzero packedZero

theorem packedRows_zero_has_zero_row {count : Nat}
    (rows : Fin count → Nat) (vector : BitVec 2176)
    (zero : packedRows rows vector = 0) (row : Fin count) :
    dotZ (rows row) vector = 0 := by
  have atRow := congrArg
    (fun word : BitVec count => word.getLsbD row.val) zero
  rw [packedRows_bit] at atRow
  have notOne : dotZ (rows row) vector ≠ 1 := by
    simpa using atRow
  exact zmod2_zero_of_ne_one _ notOne

/-- The public signature of an exact Gray-selected integer identifies an
actual candidate and visible tag bit on which its GHASH word effect is one. -/
theorem public_signature_nonzero_has_word_effect {candidateCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (slots : Fin 17 → Fin candidateCount × Fin 32)
    (vector : BitVec 2176)
    (nonzero : packedRows (publicRows candidates slots) vector ≠ 0) :
    ∃ slot : Fin 17,
      wordEffect
        (GCM64CandidateEffect.editsOfList
          (GCM64CandidateEffect.selectedBitsFromTweak vector.toNat))
        (candidates (slots slot).1) (slots slot).2 = 1 := by
  obtain ⟨slot, effect⟩ :=
    packedRows_nonzero_has_row (publicRows candidates slots) vector nonzero
  refine ⟨slot, ?_⟩
  have packedEffect :
      ((manualPackedDot 2176
        (candidateEquation (slots slot).2
          (candidates (slots slot).1).toNat) vector.toNat : Nat) : ZMod 2) =
          1 := by
    rw [manualPackedDot_eq_dotZ]
    exact effect
  rw [GCM64CandidateEffect.packed_tweak_manual_dot_effect] at packedEffect
  exact packedEffect

/-- Packed authentication and public rank progress are the actual source-word
GHASH statements for the exact integer emitted by the Gray scan. -/
theorem packed_full_tag_progress_has_source_effect {candidateCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (actual : GF128Bit.Word)
    (slots : Fin 17 → Fin candidateCount × Fin 32)
    (vector : BitVec 2176)
    (accepted : packedRows (fullRows actual) vector = 0)
    (progress : packedRows (publicRows candidates slots) vector ≠ 0) :
    (∀ output : Fin 32,
      wordEffect
        (GCM64CandidateEffect.editsOfList
          (GCM64CandidateEffect.selectedBitsFromTweak vector.toNat))
        actual output = 0) ∧
    (∃ slot : Fin 17,
      wordEffect
        (GCM64CandidateEffect.editsOfList
          (GCM64CandidateEffect.selectedBitsFromTweak vector.toNat))
        (candidates (slots slot).1) (slots slot).2 = 1) := by
  constructor
  · intro output
    have zero := packedRows_zero_has_zero_row
      (fullRows actual) vector accepted output
    have packedEffect :
        ((manualPackedDot 2176
          (candidateEquation output actual.toNat) vector.toNat : Nat) :
          ZMod 2) = 0 := by
      rw [manualPackedDot_eq_dotZ]
      exact zero
    rw [GCM64CandidateEffect.packed_tweak_manual_dot_effect] at packedEffect
    exact packedEffect
  · exact public_signature_nonzero_has_word_effect
      candidates slots vector progress

/-- A packed, source-shaped 17-edit window has a successful index in the
literal Gray scan. The first sixteen tag bits vanish on the entire selected
space, the remaining sixteen vanish at that index, and its public signature
advances rank. -/
theorem packed_window_gray_scan_progress {candidateCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (actual : GF128Bit.Word)
    (tweaks : Fin 17 → Nat)
    (bounded : ∀ choice : Fin 17, tweaks choice < 2 ^ 2176)
    (slots : Fin 17 → Fin candidateCount × Fin 32)
    (identity : ∀ choice other : Fin 17,
      ((manualPackedDot 2176
        (publicRows candidates slots other)
        (tweaks choice) : Nat) : ZMod 2) =
          if choice = other then 1 else 0)
    (forced : ∀ choice : Fin 17, ∀ row : Fin 16,
      ((manualPackedDot 2176
        (forcedRows actual row) (tweaks choice) : Nat) : ZMod 2) = 0) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      let selected := selectedTweak (packedBasis tweaks)
        (encode (BitVec.ofNat 17 index))
      packedRows (forcedRows actual) selected = 0 ∧
      packedRows (residualRows actual) selected = 0 ∧
      packedRows (publicRows candidates slots) selected ≠ 0 := by
  have identityMinor : ∀ choice : Fin 17,
      packedRows (publicRows candidates slots) (packedBasis tweaks choice) =
        (1 : BitVec 17) <<< choice.val := by
    intro choice
    exact packed_identity_minor candidates tweaks bounded slots identity choice
  obtain ⟨index, positive, boundedIndex, accepted, advanced⟩ :=
    onehot_signature_gray_scan_finds_progress
      (packedBasis tweaks)
      (packedRows (residualRows actual))
      (packedRows_xor _)
      (packedRows (publicRows candidates slots))
      (packedRows_xor _) (packedRows_zero _) identityMinor
  have lowBasis : ∀ choice : Fin 17,
      packedRows (forcedRows actual) (packedBasis tweaks choice) = 0 := by
    intro choice
    exact packed_basis_zero (forcedRows actual) tweaks bounded forced choice
  have lowAll := zero_on_selectedTweak (packedBasis tweaks)
    (packedRows (forcedRows actual))
    (packedRows_xor _) (packedRows_zero _) lowBasis
    (encode (BitVec.ofNat 17 index))
  exact ⟨index, positive, boundedIndex, lowAll, accepted, advanced⟩

/-- The universal word-level window, packed source rows, actual-key span,
and literal Gray enumeration compose into a complete one-round mathematical
progress certificate for every independent candidate space of dimension at
least two. -/
theorem universal_packed_gray_progress {candidateCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (actual : GF128Bit.Word)
    (actualInSpan : wordToField actual ∈
      Submodule.span (ZMod 2)
        (Set.range (fun index => wordToField (candidates index)))) :
    ∃ tweaks : Fin 17 → Nat,
      ∃ slots : Fin 17 → Fin candidateCount × Fin 32,
        (∀ choice, tweaks choice < 2 ^ 2176) ∧
        ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
          let selected := selectedTweak (packedBasis tweaks)
            (encode (BitVec.ofNat 17 index))
          packedRows (forcedRows actual) selected = 0 ∧
          packedRows (residualRows actual) selected = 0 ∧
          packedRows (publicRows candidates slots) selected ≠ 0 := by
  obtain ⟨choices, slots, forced, identity⟩ :=
    universal_seventeen_effect_window atLeastTwo candidates independent
  let tweaks : Fin 17 → Nat := fun choice => packEdits (choices choice)
  have bounded : ∀ choice : Fin 17, tweaks choice < 2 ^ 2176 := by
    intro choice
    exact packEdits_lt (choices choice)
  have identityPacked : ∀ choice other : Fin 17,
      ((manualPackedDot 2176 (publicRows candidates slots other)
        (tweaks choice) : Nat) : ZMod 2) =
          if choice = other then 1 else 0 := by
    intro choice other
    change ((manualPackedDot 2176
      (candidateEquation (slots other).2
        (candidates (slots other).1).toNat)
      (packEdits (choices choice)) : Nat) : ZMod 2) = _
    rw [packed_edit_effect]
    exact identity choice other
  have forcedPacked : ∀ choice : Fin 17, ∀ row : Fin 16,
      ((manualPackedDot 2176 (forcedRows actual row)
        (tweaks choice) : Nat) : ZMod 2) = 0 := by
    intro choice row
    let output : Fin 32 := ⟨row.val, by omega⟩
    change ((manualPackedDot 2176
      (candidateEquation output actual.toNat)
      (packEdits (choices choice)) : Nat) : ZMod 2) = 0
    rw [packed_edit_effect]
    exact wordEffect_zero_on_candidate_span
      (choices choice) candidates actual output actualInSpan
      (fun candidate => forced choice candidate output (by
        simp [output]))
  obtain ⟨index, positive, cap, low, high, progress⟩ :=
    packed_window_gray_scan_progress candidates actual tweaks bounded
      slots identityPacked forcedPacked
  exact ⟨tweaks, slots, bounded, index, positive, cap, low, high, progress⟩

/-- A complete 32-bit tag-acceptance certificate and a nonzero public rank
effect are both found by at most 131,071 source-shaped Gray queries. -/
theorem universal_packed_gray_full_tag_progress {candidateCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (actual : GF128Bit.Word)
    (actualInSpan : wordToField actual ∈
      Submodule.span (ZMod 2)
        (Set.range (fun index => wordToField (candidates index)))) :
    ∃ tweaks : Fin 17 → Nat,
      ∃ slots : Fin 17 → Fin candidateCount × Fin 32,
        (∀ choice, tweaks choice < 2 ^ 2176) ∧
        ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
          let selected := selectedTweak (packedBasis tweaks)
            (encode (BitVec.ofNat 17 index))
          packedRows (fullRows actual) selected = 0 ∧
          packedRows (publicRows candidates slots) selected ≠ 0 := by
  obtain ⟨tweaks, slots, bounded, index, positive, cap, low, high, progress⟩ :=
    universal_packed_gray_progress atLeastTwo candidates independent
      actual actualInSpan
  refine ⟨tweaks, slots, bounded, index, positive, cap, ?_, progress⟩
  exact full_tag_zero_of_halves actual _ low high

/-- The universal source-shaped window reaches a concrete Gray index whose
decoded ciphertext edits preserve the actual truncated GHASH tag while
changing at least one surviving candidate's visible effect. -/
theorem universal_packed_gray_source_progress {candidateCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (actual : GF128Bit.Word)
    (actualInSpan : wordToField actual ∈
      Submodule.span (ZMod 2)
        (Set.range (fun index => wordToField (candidates index)))) :
    ∃ tweaks : Fin 17 → Nat,
      ∃ slots : Fin 17 → Fin candidateCount × Fin 32,
        (∀ choice, tweaks choice < 2 ^ 2176) ∧
        ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
          let selected := selectedTweak (packedBasis tweaks)
            (encode (BitVec.ofNat 17 index))
          (∀ output : Fin 32,
            wordEffect
              (GCM64CandidateEffect.editsOfList
                (GCM64CandidateEffect.selectedBitsFromTweak selected.toNat))
              actual output = 0) ∧
          (∃ slot : Fin 17,
            wordEffect
              (GCM64CandidateEffect.editsOfList
                (GCM64CandidateEffect.selectedBitsFromTweak selected.toNat))
              (candidates (slots slot).1) (slots slot).2 = 1) := by
  obtain ⟨tweaks, slots, bounded, index, positive, cap, accepted, progress⟩ :=
    universal_packed_gray_full_tag_progress atLeastTwo candidates
      independent actual actualInSpan
  let selected := selectedTweak (packedBasis tweaks)
    (encode (BitVec.ofNat 17 index))
  obtain ⟨tagZero, rankEffect⟩ :=
    packed_full_tag_progress_has_source_effect
      candidates actual slots selected accepted progress
  exact ⟨tweaks, slots, bounded, index, positive, cap,
    tagZero, rankEffect⟩

end Cryptopals.GCM64PackedGrayWindow
