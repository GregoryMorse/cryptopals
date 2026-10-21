import Solution2_12

namespace Cryptopals.PrefixAttack
open Cryptopals.FixedXor
abbrev Block := Cryptopals.AES128.State

def alignmentPadding (prefixLength : Nat) : Nat := (16 - prefixLength % 16) % 16

theorem alignment_bounded (prefixLength : Nat) : alignmentPadding prefixLength < 16 := by
  exact Nat.mod_lt _ (by decide)

theorem alignment_exact (prefixLength : Nat) :
    (prefixLength + alignmentPadding prefixLength) % 16 = 0 := by
  unfold alignmentPadding
  omega

theorem prefix_length_from_probe (prefixLength index padding : Nat)
    (position : prefixLength + padding = index * 16) :
    index * 16 - padding = prefixLength := by omega

def normalize (key : Block) (prefixBlocks input : List Block) : List Block :=
  (Cryptopals.ECB.encrypt key (prefixBlocks ++ input)).drop prefixBlocks.length

theorem normalized_oracle (key : Block) (prefixBlocks input : List Block) :
    normalize key prefixBlocks input = Cryptopals.ECB.encrypt key input := by
  simp only [normalize, Cryptopals.ECB.encrypt, List.map_append]
  have length : (prefixBlocks.map (Cryptopals.AES128.encrypt key)).length = prefixBlocks.length := by simp
  rw [← length]
  exact List.drop_append_length

-- Two different marker values cannot produce the same AES block under one key.
theorem different_markers (key : Block) (a b : Byte) (different : a ≠ b) :
    Cryptopals.AES128.encrypt key (Vector.replicate 16 a) ≠
      Cryptopals.AES128.encrypt key (Vector.replicate 16 b) := by
  intro equal
  have plaintext := Cryptopals.AES128.encrypt_injective key _ _ equal
  have byte := congrArg (fun block : Block => block[0]) plaintext
  exact different (by simpa using byte)

def markerOracleByte (prefixLength padding : Nat) (marker : Byte)
    (prefixBytes suffixBytes : Nat → Byte) (position : Nat) : Byte :=
  if position < prefixLength then prefixBytes position
  else if position < prefixLength + padding then 0x41
  else if position < prefixLength + padding + 48 then marker
  else suffixBytes (position - prefixLength - padding - 48)

def markerOracleBlock (prefixLength padding : Nat) (marker : Byte)
    (prefixBytes suffixBytes : Nat → Byte) (block : Nat) : Block :=
  Vector.ofFn fun index =>
    markerOracleByte prefixLength padding marker prefixBytes suffixBytes
      (16 * block + index.val)

theorem aligned_marker_blocks (prefixLength : Nat) (marker : Byte)
    (prefixBytes suffixBytes : Nat → Byte) (block : Fin 3) :
    markerOracleBlock prefixLength (alignmentPadding prefixLength) marker
      prefixBytes suffixBytes
      ((prefixLength + alignmentPadding prefixLength) / 16 + block.val) =
        Vector.replicate 16 marker := by
  have aligned := alignment_exact prefixLength
  apply Vector.ext
  intro index bound
  have position :
      prefixLength + alignmentPadding prefixLength ≤
        16 * ((prefixLength + alignmentPadding prefixLength) / 16 + block.val) + index ∧
      16 * ((prefixLength + alignmentPadding prefixLength) / 16 + block.val) + index <
        prefixLength + alignmentPadding prefixLength + 48 := by omega
  have outsidePrefix : ¬(16 *
      ((prefixLength + alignmentPadding prefixLength) / 16 + block.val) + index <
      prefixLength) := by omega
  have outsidePad : ¬(16 *
      ((prefixLength + alignmentPadding prefixLength) / 16 + block.val) + index <
      prefixLength + alignmentPadding prefixLength) := by omega
  simp [markerOracleBlock, markerOracleByte, outsidePrefix, outsidePad, position.2]

theorem aligned_marker_ciphertexts_differ (key : Block) (prefixLength : Nat)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) (block : Fin 3) :
    Cryptopals.AES128.encrypt key
      (markerOracleBlock prefixLength (alignmentPadding prefixLength) first
        prefixBytes suffixBytes
        ((prefixLength + alignmentPadding prefixLength) / 16 + block.val)) ≠
    Cryptopals.AES128.encrypt key
      (markerOracleBlock prefixLength (alignmentPadding prefixLength) second
        prefixBytes suffixBytes
        ((prefixLength + alignmentPadding prefixLength) / 16 + block.val)) := by
  simpa [aligned_marker_blocks] using different_markers key first second different

theorem markers_agree_before_run (prefixLength block : Nat) (first second : Byte)
    (prefixBytes suffixBytes : Nat → Byte)
    (before : block < (prefixLength + alignmentPadding prefixLength) / 16) :
    markerOracleBlock prefixLength (alignmentPadding prefixLength) first
      prefixBytes suffixBytes block =
    markerOracleBlock prefixLength (alignmentPadding prefixLength) second
      prefixBytes suffixBytes block := by
  have aligned := alignment_exact prefixLength
  apply Vector.ext
  intro index bound
  have outside : 16 * block + index <
      prefixLength + alignmentPadding prefixLength := by omega
  simp only [markerOracleBlock, Vector.getElem_ofFn]
  by_cases inPrefix : 16 * block + index < prefixLength
  · simp [markerOracleByte, inPrefix]
  · simp [markerOracleByte, inPrefix, outside]

theorem markers_agree_after_run (prefixLength block : Nat) (first second : Byte)
    (prefixBytes suffixBytes : Nat → Byte)
    (after : (prefixLength + alignmentPadding prefixLength) / 16 + 3 ≤ block) :
    markerOracleBlock prefixLength (alignmentPadding prefixLength) first
      prefixBytes suffixBytes block =
    markerOracleBlock prefixLength (alignmentPadding prefixLength) second
      prefixBytes suffixBytes block := by
  have aligned := alignment_exact prefixLength
  apply Vector.ext
  intro index bound
  have outside : prefixLength + alignmentPadding prefixLength + 48 ≤
      16 * block + index := by omega
  have pastPrefix : ¬(16 * block + index < prefixLength) := by omega
  have pastPadding : ¬(16 * block + index <
      prefixLength + alignmentPadding prefixLength) := by omega
  have pastRun : ¬(16 * block + index <
      prefixLength + alignmentPadding prefixLength + 48) := by omega
  simp [markerOracleBlock, markerOracleByte, pastPrefix, pastPadding, pastRun]

def markerTripleDetected (key : Block) (prefixLength : Nat) (first second : Byte)
    (prefixBytes suffixBytes : Nat → Byte) (block : Nat) : Prop :=
  let query := fun marker index =>
    Cryptopals.AES128.encrypt key
      (markerOracleBlock prefixLength (alignmentPadding prefixLength) marker
        prefixBytes suffixBytes index)
  query first block = query first (block + 1) ∧
    query first (block + 1) = query first (block + 2) ∧
    query second block = query second (block + 1) ∧
    query second (block + 1) = query second (block + 2) ∧
    query first block ≠ query second block

theorem marker_triple_detects_exact_prefix (key : Block) (prefixLength block : Nat)
    (first second : Byte) (prefixBytes suffixBytes : Nat → Byte)
    (detected : markerTripleDetected key prefixLength first second
      prefixBytes suffixBytes block) :
    block = (prefixLength + alignmentPadding prefixLength) / 16 := by
  let q := (prefixLength + alignmentPadding prefixLength) / 16
  by_cases equal : block = q
  · exact equal
  by_cases before : block < q
  · have same := markers_agree_before_run prefixLength block first second
      prefixBytes suffixBytes before
    exact False.elim (detected.2.2.2.2
      (congrArg (Cryptopals.AES128.encrypt key) same))
  · have after : q + 3 ≤ block + 2 := by omega
    have same := markers_agree_after_run prefixLength (block + 2) first second
      prefixBytes suffixBytes after
    have left :
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength (alignmentPadding prefixLength) first
          prefixBytes suffixBytes block) =
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength (alignmentPadding prefixLength) first
          prefixBytes suffixBytes (block + 2)) :=
      detected.1.trans detected.2.1
    have right :
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength (alignmentPadding prefixLength) second
          prefixBytes suffixBytes block) =
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength (alignmentPadding prefixLength) second
          prefixBytes suffixBytes (block + 2)) :=
      detected.2.2.1.trans detected.2.2.2.1
    exact False.elim (detected.2.2.2.2 (left.trans
      ((congrArg (Cryptopals.AES128.encrypt key) same).trans right.symm)))

theorem marker_triple_exists (key : Block) (prefixLength : Nat)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) :
    markerTripleDetected key prefixLength first second prefixBytes suffixBytes
      ((prefixLength + alignmentPadding prefixLength) / 16) := by
  let q := (prefixLength + alignmentPadding prefixLength) / 16
  have atBlock (marker : Byte) (offset : Fin 3) :
      markerOracleBlock prefixLength (alignmentPadding prefixLength) marker
        prefixBytes suffixBytes (q + offset.val) = Vector.replicate 16 marker :=
    aligned_marker_blocks prefixLength marker prefixBytes suffixBytes offset
  have first0 : markerOracleBlock prefixLength (alignmentPadding prefixLength) first
      prefixBytes suffixBytes q = Vector.replicate 16 first := by
    simpa using atBlock first ⟨0, by decide⟩
  have first1 := atBlock first ⟨1, by decide⟩
  have first2 := atBlock first ⟨2, by decide⟩
  have second0 : markerOracleBlock prefixLength (alignmentPadding prefixLength) second
      prefixBytes suffixBytes q = Vector.replicate 16 second := by
    simpa using atBlock second ⟨0, by decide⟩
  have second1 := atBlock second ⟨1, by decide⟩
  have second2 := atBlock second ⟨2, by decide⟩
  have distinct := different_markers key first second different
  change markerTripleDetected key prefixLength first second prefixBytes suffixBytes q
  simpa [markerTripleDetected, first0, first1, first2,
    second0, second1, second2] using distinct

def run : IO Unit := IO.println s!"Prefix 53: alignment padding {alignmentPadding 53}"

end Cryptopals.PrefixAttack
