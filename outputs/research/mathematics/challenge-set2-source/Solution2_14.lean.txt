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

theorem alignment_unique (prefixLength padding : Nat)
    (bounded : padding < 16)
    (aligned : (prefixLength + padding) % 16 = 0) :
    padding = alignmentPadding prefixLength := by
  have targetBound := alignment_bounded prefixLength
  have targetAligned := alignment_exact prefixLength
  omega

/-- The finite host padding range contains exactly one aligned trial. -/
def alignmentScan (prefixLength : Nat) : Option Nat :=
  (List.range 16).find?
    (fun padding => decide ((prefixLength + padding) % 16 = 0))

theorem alignment_scan_returns_exact_padding (prefixLength : Nat) :
    alignmentScan prefixLength = some (alignmentPadding prefixLength) := by
  have found : (alignmentScan prefixLength).isSome := by
    rw [alignmentScan, List.find?_isSome]
    exact ⟨alignmentPadding prefixLength,
      List.mem_range.mpr (alignment_bounded prefixLength),
      decide_eq_true (alignment_exact prefixLength)⟩
  cases observed : alignmentScan prefixLength with
  | none => simp [observed] at found
  | some padding =>
      have inRange : padding < 16 :=
        List.mem_range.mp
          (List.mem_of_find?_eq_some (p :=
            fun candidate => decide ((prefixLength + candidate) % 16 = 0))
            (by simpa only [alignmentScan] using observed))
      have aligned : (prefixLength + padding) % 16 = 0 := by
        have accepted := List.find?_some (p :=
          fun candidate => decide ((prefixLength + candidate) % 16 = 0))
          (by simpa only [alignmentScan] using observed)
        simpa only [decide_eq_true_eq] using accepted
      exact congrArg some
        (alignment_unique prefixLength padding inRange aligned)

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

/-- The two source probes differ at precisely the forty-eight marker bytes,
for every trial padding, regardless of prefix or suffix contents. -/
theorem marker_byte_difference_iff (prefixLength padding : Nat)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) (position : Nat) :
    markerOracleByte prefixLength padding first prefixBytes suffixBytes
      position ≠
        markerOracleByte prefixLength padding second prefixBytes suffixBytes
          position ↔
      prefixLength + padding ≤ position ∧
        position < prefixLength + padding + 48 := by
  unfold markerOracleByte
  by_cases inPrefix : position < prefixLength
  · simp [inPrefix]
    omega
  · by_cases inPadding : position < prefixLength + padding
    · simp [inPrefix, inPadding]
      omega
    · by_cases inMarker : position < prefixLength + padding + 48
      · simp [inPrefix, inPadding, inMarker, different]
        omega
      · simp [inPrefix, inPadding, inMarker]

/-- At any trial padding, the plaintext blocks of the two probes differ
exactly when that block intersects the marker interval. -/
theorem marker_block_difference_iff (prefixLength padding : Nat)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) (block : Nat) :
    markerOracleBlock prefixLength padding first prefixBytes suffixBytes block ≠
      markerOracleBlock prefixLength padding second prefixBytes suffixBytes
        block ↔
      ∃ index : Fin 16,
        prefixLength + padding ≤ 16 * block + index.val ∧
          16 * block + index.val < prefixLength + padding + 48 := by
  constructor
  · intro unequal
    apply Classical.byContradiction
    intro absent
    have equal :
        markerOracleBlock prefixLength padding first prefixBytes suffixBytes
          block =
        markerOracleBlock prefixLength padding second prefixBytes suffixBytes
          block := by
      apply Vector.ext
      intro index bound
      by_cases sameByte :
          markerOracleByte prefixLength padding first prefixBytes suffixBytes
            (16 * block + index) =
          markerOracleByte prefixLength padding second prefixBytes suffixBytes
            (16 * block + index)
      · simpa [markerOracleBlock] using sameByte
      · exact False.elim (absent ⟨⟨index, bound⟩,
          (marker_byte_difference_iff prefixLength padding first second
            different prefixBytes suffixBytes _).mp sameByte⟩)
    exact unequal equal
  · rintro ⟨index, inside⟩ equal
    have atIndex := congrArg (fun word : Block => word[index.val]) equal
    have sourceNe :=
      (marker_byte_difference_iff prefixLength padding first second
        different prefixBytes suffixBytes _).mpr inside
    exact sourceNe (by simpa [markerOracleBlock] using atIndex)

theorem marker_cipher_block_difference_iff (key : Block)
    (prefixLength padding : Nat) (first second : Byte)
    (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) (block : Nat) :
    Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding first prefixBytes suffixBytes
          block) ≠
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding second prefixBytes suffixBytes
          block) ↔
      ∃ index : Fin 16,
        prefixLength + padding ≤ 16 * block + index.val ∧
          16 * block + index.val < prefixLength + padding + 48 := by
  constructor
  · intro encryptedNe
    apply (marker_block_difference_iff prefixLength padding first second
      different prefixBytes suffixBytes block).mp
    intro same
    exact encryptedNe (congrArg (Cryptopals.AES128.encrypt key) same)
  · intro intersects encryptedEq
    have plaintextNe :=
      (marker_block_difference_iff prefixLength padding first second
        different prefixBytes suffixBytes block).mpr intersects
    exact plaintextNe (Cryptopals.AES128.encrypt_injective key _ _ encryptedEq)

theorem marker_interval_intersects_block (start block : Nat) :
    (∃ index : Fin 16,
      start ≤ 16 * block + index.val ∧
        16 * block + index.val < start + 48) ↔
      16 * block < start + 48 ∧ start < 16 * (block + 1) := by
  constructor
  · rintro ⟨index, lower, upper⟩
    constructor <;> omega
  · rintro ⟨beforeEnd, afterStart⟩
    by_cases beginsBefore : start ≤ 16 * block
    · refine ⟨⟨0, by decide⟩, ?_, ?_⟩ <;> omega
    · refine ⟨⟨start - 16 * block, by omega⟩, ?_, ?_⟩
      · dsimp
        omega
      · dsimp
        omega

theorem marker_cipher_block_difference_range (key : Block)
    (prefixLength padding : Nat) (first second : Byte)
    (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) (block : Nat) :
    Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding first prefixBytes suffixBytes
          block) ≠
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding second prefixBytes suffixBytes
          block) ↔
      16 * block < prefixLength + padding + 48 ∧
        prefixLength + padding < 16 * (block + 1) := by
  rw [marker_cipher_block_difference_iff key prefixLength padding
    first second different prefixBytes suffixBytes block]
  exact marker_interval_intersects_block (prefixLength + padding) block

/-- Across the two encrypted probes, exactly three consecutive block indices
differ at the correct alignment, and four at every other trial padding. -/
theorem marker_cipher_difference_indices (key : Block)
    (prefixLength padding : Nat) (first second : Byte)
    (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) (block : Nat) :
    Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding first prefixBytes suffixBytes
          block) ≠
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding second prefixBytes suffixBytes
          block) ↔
      (prefixLength + padding) / 16 ≤ block ∧
        block < (prefixLength + padding) / 16 +
          (if (prefixLength + padding) % 16 = 0 then 3 else 4) := by
  rw [marker_cipher_block_difference_range key prefixLength padding
    first second different prefixBytes suffixBytes block]
  have split : prefixLength + padding =
      16 * ((prefixLength + padding) / 16) +
        (prefixLength + padding) % 16 := by omega
  have remainder : (prefixLength + padding) % 16 < 16 :=
    Nat.mod_lt _ (by decide)
  by_cases aligned : (prefixLength + padding) % 16 = 0
  · simp only [aligned, ite_true]
    omega
  · simp only [aligned, ite_false]
    omega

/-- The first differing block is the block containing the first marker
byte, for every trial padding. -/
theorem marker_cipher_first_difference (key : Block)
    (prefixLength padding : Nat) (first second : Byte)
    (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) :
    let q := (prefixLength + padding) / 16
    (∀ block < q,
      Cryptopals.AES128.encrypt key
          (markerOracleBlock prefixLength padding first prefixBytes
            suffixBytes block) =
        Cryptopals.AES128.encrypt key
          (markerOracleBlock prefixLength padding second prefixBytes
            suffixBytes block)) ∧
    Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding first prefixBytes
          suffixBytes q) ≠
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding second prefixBytes
          suffixBytes q) := by
  dsimp
  constructor
  · intro block before
    apply Classical.not_not.mp
    intro difference
    have range := (marker_cipher_difference_indices key prefixLength padding
      first second different prefixBytes suffixBytes block).mp difference
    omega
  · apply (marker_cipher_difference_indices key prefixLength padding
      first second different prefixBytes suffixBytes _).mpr
    by_cases aligned : (prefixLength + padding) % 16 = 0
    · simp [aligned]
    · simp [aligned]

/-- The fourth block after the first difference is equal across the probes
if and only if the marker run begins on a block boundary. -/
theorem marker_cipher_fourth_equal_iff_aligned (key : Block)
    (prefixLength padding : Nat) (first second : Byte)
    (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) :
    let fourth := (prefixLength + padding) / 16 + 3
    Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding first prefixBytes
          suffixBytes fourth) =
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding second prefixBytes
          suffixBytes fourth) ↔
      (prefixLength + padding) % 16 = 0 := by
  dsimp
  have range := marker_cipher_difference_indices key prefixLength padding
    first second different prefixBytes suffixBytes
      ((prefixLength + padding) / 16 + 3)
  by_cases aligned : (prefixLength + padding) % 16 = 0
  · simp only [aligned, ite_true] at range ⊢
    have noDifference : ¬(
        Cryptopals.AES128.encrypt key
          (markerOracleBlock prefixLength padding first prefixBytes
            suffixBytes ((prefixLength + padding) / 16 + 3)) ≠
        Cryptopals.AES128.encrypt key
          (markerOracleBlock prefixLength padding second prefixBytes
            suffixBytes ((prefixLength + padding) / 16 + 3))) := by
      intro difference
      have impossible := range.mp difference
      omega
    exact ⟨fun _ => trivial,
      fun _ => Classical.not_not.mp noDifference⟩
  · simp only [aligned, ite_false] at range ⊢
    have difference := range.mpr (by omega)
    exact ⟨fun equal => (difference equal).elim,
      fun impossible => impossible.elim⟩

/-- PKCS#7 always supplies the entire fourth ciphertext block, including
when the marker ends on a block boundary and the secret suffix is empty. -/
theorem fourth_probe_block_exists (prefixLength padding suffixLength : Nat) :
    16 * ((prefixLength + padding) / 16 + 4) ≤
      Cryptopals.SuffixAttack.paddedLength
        (prefixLength + padding + 48 + suffixLength) := by
  unfold Cryptopals.SuffixAttack.paddedLength
  have startSplit : prefixLength + padding =
      16 * ((prefixLength + padding) / 16) +
        (prefixLength + padding) % 16 := by omega
  have totalSplit : prefixLength + padding + 48 + suffixLength =
      16 * ((prefixLength + padding + 48 + suffixLength) / 16) +
        (prefixLength + padding + 48 + suffixLength) % 16 := by omega
  have startRemainder : (prefixLength + padding) % 16 < 16 :=
    Nat.mod_lt _ (by decide)
  have totalRemainder :
      (prefixLength + padding + 48 + suffixLength) % 16 < 16 :=
    Nat.mod_lt _ (by decide)
  omega

/-- Source-shaped outer loop: two chosen-marker ciphertexts per trial, then
test the fourth block after their first difference. -/
def observedAlignmentScan (key : Block) (prefixLength : Nat)
    (first second : Byte) (prefixBytes suffixBytes : Nat → Byte) :
    Option Nat :=
  (List.range 16).find? (fun padding => decide (
    let fourth := (prefixLength + padding) / 16 + 3
    Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding first prefixBytes
          suffixBytes fourth) =
      Cryptopals.AES128.encrypt key
        (markerOracleBlock prefixLength padding second prefixBytes
          suffixBytes fourth)))

theorem observed_alignment_scan_exact (key : Block) (prefixLength : Nat)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) :
    observedAlignmentScan key prefixLength first second prefixBytes
      suffixBytes = some (alignmentPadding prefixLength) := by
  have predicateEq :
      (fun padding => decide (
        let fourth := (prefixLength + padding) / 16 + 3
        Cryptopals.AES128.encrypt key
            (markerOracleBlock prefixLength padding first prefixBytes
              suffixBytes fourth) =
          Cryptopals.AES128.encrypt key
            (markerOracleBlock prefixLength padding second prefixBytes
              suffixBytes fourth))) =
        (fun padding => decide ((prefixLength + padding) % 16 = 0)) := by
    funext padding
    simp only [marker_cipher_fourth_equal_iff_aligned key prefixLength padding
      first second different prefixBytes suffixBytes]
  unfold observedAlignmentScan
  rw [predicateEq]
  exact alignment_scan_returns_exact_padding prefixLength

/-- The host's returned length, padding, and skipped-block count are exact. -/
def discoveredPrefix (key : Block) (prefixLength : Nat)
    (first second : Byte) (prefixBytes suffixBytes : Nat → Byte) :
    Option (Nat × Nat × Nat) := do
  let padding ← observedAlignmentScan key prefixLength first second
    prefixBytes suffixBytes
  let block := (prefixLength + padding) / 16
  pure (block * 16 - padding, padding, block)

theorem discovered_prefix_exact (key : Block) (prefixLength : Nat)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes suffixBytes : Nat → Byte) :
    discoveredPrefix key prefixLength first second prefixBytes suffixBytes =
      some (prefixLength, alignmentPadding prefixLength,
        (prefixLength + alignmentPadding prefixLength) / 16) := by
  have aligned := alignment_exact prefixLength
  have position : prefixLength + alignmentPadding prefixLength =
      (prefixLength + alignmentPadding prefixLength) / 16 * 16 := by
    omega
  have exactLength := prefix_length_from_probe prefixLength
    ((prefixLength + alignmentPadding prefixLength) / 16)
    (alignmentPadding prefixLength) position
  simp [discoveredPrefix,
    observed_alignment_scan_exact key prefixLength first second different
      prefixBytes suffixBytes, exactLength]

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
