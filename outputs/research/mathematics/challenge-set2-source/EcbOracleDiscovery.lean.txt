import Solution2_14
import RepeatingXorPeriod

set_option autoImplicit false

/-! Finite observed-only discovery. The executable definitions receive
length/block callbacks and public bounds, never a true suffix/prefix length
or a successful first-difference index. Secrets occur only in model proofs. -/
namespace Cryptopals.EcbOracleDiscovery

open FixedXor SuffixAttack PrefixAttack RepeatingXorPeriod

abbrev Block := Cryptopals.AES128.State

def lengthGrowth (query : Nat → Nat) : Option Nat :=
  scan (fun count => decide (query 0 < query count)) 1 256

theorem length_growth_exact (length : Nat) :
    lengthGrowth (fun count => paddedLength (length + count)) = some (16 - length % 16) := by
  let gap := 16 - length % 16
  have bounds : 1 ≤ gap ∧ gap ≤ 16 := by
    have remainder := Nat.mod_lt length (by decide : 0 < 16)
    dsimp only [gap]; omega
  let test := fun count => decide (paddedLength (length + 0) < paddedLength (length + count))
  have passes : test gap = true := by
    have grows := SuffixAttack.length_growth length
    simp only [test, Nat.add_zero, gap, grows, decide_eq_true_eq]
    omega
  obtain ⟨result, returned⟩ := scan_total test 256 1 gap bounds.1 (by omega) passes
  have valid := scan_return test 256 1 result returned
  have minimal := scan_minimal test 256 1 result gap returned bounds.1 (by omega) passes
  have same : result = gap := by
    by_cases early : result < gap
    · have unchanged := no_earlier_growth length result early
      have strict := of_decide_eq_true valid.2.2
      simp only [Nat.add_zero, unchanged] at strict
      exact False.elim (Nat.lt_irrefl _ strict)
    · omega
  simpa only [lengthGrowth, test, same, gap] using returned

def sizes (query : Nat → Nat) : Option (Nat × Nat) := do
  let growth ← lengthGrowth query
  pure (query growth - query 0, query 0 - growth)

theorem discovered_sizes_exact (length : Nat) :
    sizes (fun count => paddedLength (length + count)) = some (16, length) := by
  change (lengthGrowth (fun count => paddedLength (length + count))).bind
    (fun growth => some (paddedLength (length + growth) - paddedLength (length + 0),
      paddedLength (length + 0) - growth)) = some (16, length)
  rw [length_growth_exact]
  simp only [Option.bind_some, Nat.add_zero,
    SuffixAttack.length_growth, Nat.add_sub_cancel_left, suffix_length_exact]

def recoverSuffix (lengthQuery : Nat → Nat) (dictionary : Block → Block)
    (target : Nat → Block) : Option (List Byte) := do
  let observed ← sizes lengthQuery
  if observed.1 = 16 then recoverSteps dictionary contextFromPrefix target observed.2 [] else none

theorem complete_observed_suffix (key : Block) (secret : List Byte) :
    recoverSuffix (fun count => paddedLength (secret.length + count))
      (Cryptopals.AES128.encrypt key) (targetOracle key contextFromPrefix secret) = some secret := by
  change (sizes (fun count => paddedLength (secret.length + count))).bind _ = some secret
  rw [discovered_sizes_exact]
  simp only [Option.bind_some, ↓reduceIte]
  exact complete_suffix_recovery key secret

abbrev BlockQuery := Byte → Nat → Nat → Block
abbrev Metadata := Nat × Nat × Nat

def firstDifference (query : BlockQuery) (first second : Byte) (padding count : Nat) : Option Nat :=
  scan (fun block => decide (query first padding block ≠ query second padding block)) 0 count

def probeAt (query : BlockQuery) (blockCount : Nat → Nat) (first second : Byte)
    (padding : Nat) : Option Metadata := do
  let block ← firstDifference query first second padding (blockCount padding)
  if block + 3 < blockCount padding then
    if query first padding (block + 3) = query second padding (block + 3)
    then some (block * 16 - padding, padding, block) else none
  else none

def discoverPrefix (query : BlockQuery) (blockCount : Nat → Nat) (first second : Byte) : Option Metadata := do
  let padding ← scan (fun padding => (probeAt query blockCount first second padding).isSome) 0 16
  probeAt query blockCount first second padding

def modelQuery (key : Block) (prefixLength : Nat) (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte) : BlockQuery :=
  fun marker padding block => Cryptopals.AES128.encrypt key
    (markerOracleBlock prefixLength padding marker prefixBytes (suffixBytes padding) block)

def modelBlockCount (prefixLength suffixLength padding : Nat) : Nat :=
  paddedLength (prefixLength + padding + 48 + suffixLength) / 16

theorem fourth_block_inbounds (prefixLength suffixLength padding : Nat) :
    (prefixLength + padding) / 16 + 3 < modelBlockCount prefixLength suffixLength padding := by
  have existsBlock := fourth_probe_block_exists prefixLength padding suffixLength
  unfold modelBlockCount
  omega

theorem first_difference_exact (key : Block) (prefixLength suffixLength padding : Nat)
    (first second : Byte) (different : first ≠ second) (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte) :
    firstDifference (modelQuery key prefixLength prefixBytes suffixBytes) first second padding
      (modelBlockCount prefixLength suffixLength padding) = some ((prefixLength + padding) / 16) := by
  let index := (prefixLength + padding) / 16
  let test := fun block => decide (
    modelQuery key prefixLength prefixBytes suffixBytes first padding block ≠
      modelQuery key prefixLength prefixBytes suffixBytes second padding block)
  have inside : index < modelBlockCount prefixLength suffixLength padding := by
    have fourth := fourth_block_inbounds prefixLength suffixLength padding
    dsimp only [index]; omega
  have passes : test index = true := by
    exact decide_eq_true (marker_cipher_first_difference key prefixLength padding first second
      different prefixBytes (suffixBytes padding)).2
  obtain ⟨result, returned⟩ := scan_total test (modelBlockCount prefixLength suffixLength padding)
    0 index (Nat.zero_le _) (by simpa using inside) passes
  have valid := scan_return test (modelBlockCount prefixLength suffixLength padding) 0 result returned
  have minimal := scan_minimal test (modelBlockCount prefixLength suffixLength padding) 0 result index
    returned (Nat.zero_le _) (by simpa using inside) passes
  have lower : index ≤ result := by
    have observed := of_decide_eq_true valid.2.2
    exact (marker_cipher_difference_indices key prefixLength padding first second different
      prefixBytes (suffixBytes padding) result).1 observed |>.1
  have same : result = index := Nat.le_antisymm minimal lower
  simpa only [firstDifference, test, same, index] using returned

theorem observed_probe_exact (key : Block) (prefixLength suffixLength padding : Nat)
    (first second : Byte) (different : first ≠ second) (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte) :
    probeAt (modelQuery key prefixLength prefixBytes suffixBytes)
      (modelBlockCount prefixLength suffixLength) first second padding =
        if (prefixLength + padding) % 16 = 0 then
          some (prefixLength, padding, (prefixLength + padding) / 16) else none := by
  unfold probeAt
  rw [first_difference_exact key prefixLength suffixLength padding first second different prefixBytes suffixBytes]
  change (some ((prefixLength + padding) / 16)).bind _ = _
  simp only [Option.bind_some, fourth_block_inbounds, ↓reduceIte]
  have observed := marker_cipher_fourth_equal_iff_aligned key prefixLength padding first second
    different prefixBytes (suffixBytes padding)
  change (if modelQuery key prefixLength prefixBytes suffixBytes first padding ((prefixLength + padding) / 16 + 3) =
      modelQuery key prefixLength prefixBytes suffixBytes second padding ((prefixLength + padding) / 16 + 3)
    then some (((prefixLength + padding) / 16) * 16 - padding, padding, (prefixLength + padding) / 16)
    else none) = _
  by_cases aligned : (prefixLength + padding) % 16 = 0
  · have equal := observed.2 aligned
    have length : ((prefixLength + padding) / 16) * 16 - padding = prefixLength := by omega
    simp only [modelQuery] at *
    simp only [equal, aligned, ↓reduceIte, length]
  · have unequal := mt observed.1 aligned
    simp only [modelQuery] at *
    simp only [unequal, aligned, ↓reduceIte]

theorem observed_prefix_exact (key : Block) (prefixLength suffixLength : Nat)
    (first second : Byte) (different : first ≠ second) (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte) :
    discoverPrefix (modelQuery key prefixLength prefixBytes suffixBytes)
      (modelBlockCount prefixLength suffixLength) first second =
        some (prefixLength, alignmentPadding prefixLength, (prefixLength + alignmentPadding prefixLength) / 16) := by
  let test := fun padding => (probeAt (modelQuery key prefixLength prefixBytes suffixBytes)
    (modelBlockCount prefixLength suffixLength) first second padding).isSome
  have passes : test (alignmentPadding prefixLength) = true := by
    simp only [test, observed_probe_exact key prefixLength suffixLength _ first second different
      prefixBytes suffixBytes, alignment_exact, ↓reduceIte, Option.isSome_some]
  obtain ⟨padding, returned⟩ := scan_total test 16 0 (alignmentPadding prefixLength)
    (Nat.zero_le _) (by simpa using alignment_bounded prefixLength) passes
  have valid := scan_return test 16 0 padding returned
  have aligned : (prefixLength + padding) % 16 = 0 := by
    have success := valid.2.2
    simp only [test, observed_probe_exact key prefixLength suffixLength padding first second different
      prefixBytes suffixBytes] at success
    split at success
    next aligned => exact aligned
    next invalid => contradiction
  have same := alignment_unique prefixLength padding (by omega) aligned
  unfold discoverPrefix
  change (scan test 0 16).bind _ = _
  rw [returned]
  change probeAt (modelQuery key prefixLength prefixBytes suffixBytes)
    (modelBlockCount prefixLength suffixLength) first second padding = _
  rw [observed_probe_exact key prefixLength suffixLength padding first second different prefixBytes suffixBytes,
    ite_eq_left aligned, same]

def dictionaryAfter (query : Metadata → Block → List Block) (metadata : Metadata) (block : Block) : Block :=
  (query metadata block).getD metadata.2.2 (Vector.replicate 16 0)

def recoverPrefixed (query : BlockQuery) (blockCount : Nat → Nat) (first second : Byte)
    (lengthQuery : Metadata → Nat → Nat) (dictionary : Metadata → Block → List Block)
    (target : Metadata → Nat → Block) : Option (Metadata × List Byte) := do
  let metadata ← discoverPrefix query blockCount first second
  let secret ← recoverSuffix (lengthQuery metadata) (dictionaryAfter dictionary metadata) (target metadata)
  pure (metadata, secret)

theorem dictionary_after_prefix (key : Block) (prefixBlocks : List Block) (block : Block) :
    (Cryptopals.ECB.encrypt key (prefixBlocks ++ [block])).getD prefixBlocks.length
      (Vector.replicate 16 0) = Cryptopals.AES128.encrypt key block := by
  simp only [Cryptopals.ECB.encrypt, List.map_append]
  have count : (prefixBlocks.map (Cryptopals.AES128.encrypt key)).length = prefixBlocks.length := by simp
  rw [← count, List.getD_eq_getElem?_getD, List.getElem?_append_right (Nat.le_refl _)]
  simp

theorem padded_prefix_length (blocks length count : Nat) :
    paddedLength (blocks * 16 + length + count) - blocks * 16 = paddedLength (length + count) := by
  have modular : (blocks * 16 + length + count) % 16 = (length + count) % 16 := by omega
  unfold paddedLength
  rw [modular]
  omega

theorem complete_observed_prefixed (key : Block) (prefixLength : Nat) (prefixBlocks : List Block)
    (secret : List Byte) (first second : Byte) (different : first ≠ second)
    (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte)
    (count : prefixBlocks.length = (prefixLength + alignmentPadding prefixLength) / 16) :
    recoverPrefixed (modelQuery key prefixLength prefixBytes suffixBytes)
      (modelBlockCount prefixLength secret.length) first second
      (fun metadata n => paddedLength (prefixBlocks.length * 16 + secret.length + n) - metadata.2.2 * 16)
      (fun _ block => Cryptopals.ECB.encrypt key (prefixBlocks ++ [block]))
      (fun _ => targetOracle key contextFromPrefix secret) =
        some ((prefixLength, alignmentPadding prefixLength,
          (prefixLength + alignmentPadding prefixLength) / 16), secret) := by
  change (discoverPrefix _ _ _ _).bind _ = _
  rw [observed_prefix_exact key prefixLength secret.length first second different prefixBytes suffixBytes]
  simp only [Option.bind_some]
  have lengthLaw :
      (fun n => paddedLength (prefixBlocks.length * 16 + secret.length + n) -
        ((prefixLength + alignmentPadding prefixLength) / 16) * 16) =
      (fun n => paddedLength (secret.length + n)) := by
    funext n
    rw [← count]
    exact padded_prefix_length prefixBlocks.length secret.length n
  have dictionaryLaw :
      dictionaryAfter (fun _ block => Cryptopals.ECB.encrypt key (prefixBlocks ++ [block]))
        (prefixLength, alignmentPadding prefixLength, (prefixLength + alignmentPadding prefixLength) / 16) =
      Cryptopals.AES128.encrypt key := by
    funext block
    unfold dictionaryAfter
    simp only
    rw [← count]
    exact dictionary_after_prefix key prefixBlocks block
  change (recoverSuffix _ _ _).bind _ = _
  rw [lengthLaw, dictionaryLaw, complete_observed_suffix key secret]
  rfl

end Cryptopals.EcbOracleDiscovery
