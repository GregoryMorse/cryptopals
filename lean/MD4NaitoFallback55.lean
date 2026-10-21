import MD4NaitoSearch55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoFallback55

open Cryptopals.MD4NaitoSearch55

/-- The block immediately before the inner search for the one-bit variant of
    Naito's published random input. Python and C# test source-to-block replay. -/
def prepared : Block :=
  ⟨#[0x348b9d36, 0x6e2dfca0, 0xb5b88fc3, 0x1c90be5e,
     0x15a6433d, 0x9e4d90a9, 0x44f39aca, 0x1b36925f,
     0x0988bec8, 0xcbf55759, 0x06ab3396, 0xa1a173ab,
     0x9e5ba5af, 0x59606463, 0x3084fa82, 0x006908a5], by decide⟩

def expected : Block :=
  ⟨#[0x348b9d36, 0x6e2dfca0, 0xb5b88fc3, 0x1c90be5e,
     0x15a6433d, 0x9e4d90a9, 0x44f39aca, 0x1b36925f,
     0x0988bec8, 0xcbf55759, 0x06ab3396, 0xa1a17bdb,
     0x9e5ba5af, 0x59606463, 0x3084fa82, 0xbee908a5], by decide⟩

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
/-- The prepared fallback fixture satisfies all three *sufficient* Naito
    shields over the full 19-bit mask, not merely for the successful index 7. -/
theorem prepared_free_mask_conditions :
    let before := Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial prepared 11
    let mask := Cryptopals.MD4NaitoThird55.freeB3Mask
    mask &&& before[1] = mask &&& before[2] ∧
      mask &&& (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial prepared 13)[1] = 0 ∧
      mask &&& (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial prepared 14)[1] = mask := by
  decide +kernel

/-- Every admissible submask preserves the first-round rejoin and the
    second-round state through b5 on this fallback fixture. -/
theorem prepared_submask_preserves_b5 (mask : Word)
    (subset : mask &&& Cryptopals.MD4NaitoThird55.freeB3Mask = mask) :
    let candidate := Cryptopals.MD4NaitoThird55.naitoMaskedCandidate
      prepared mask
    Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial candidate 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial prepared 16 ∧
      Cryptopals.MD4SecondRound55.secondPrefix candidate 4 =
        Cryptopals.MD4SecondRound55.secondPrefix prepared 4 := by
  have base := prepared_free_mask_conditions
  dsimp at base ⊢
  obtain ⟨same, zero, ones⟩ :=
    Cryptopals.MD4NaitoThird55.free_conditions_for_submask
      mask Cryptopals.MD4NaitoThird55.freeB3Mask
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial prepared 11)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial prepared 11)[2]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial prepared 13)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial prepared 14)[1]
      subset base.1 base.2.1 base.2.2
  exact ⟨Cryptopals.MD4NaitoThird55.naito_candidate_preserves_first_round
      prepared mask same zero ones,
    Cryptopals.MD4NaitoThird55.naito_candidate_preserves_b5
      prepared mask same zero ones⟩

/-- The fallback edits only m11 and m15. Round two reads neither word
    before c6, so every shielded submask keeps all seven prefix states. -/
theorem prepared_submask_preserves_through_c6 (mask : Word)
    (subset : mask &&& Cryptopals.MD4NaitoThird55.freeB3Mask = mask) :
    Cryptopals.MD4SecondRound55.secondPrefix
      (Cryptopals.MD4NaitoThird55.naitoMaskedCandidate prepared mask) 7 =
        Cryptopals.MD4SecondRound55.secondPrefix prepared 7 := by
  exact Cryptopals.MD4NaitoThird55.naito_candidate_preserves_through_c6
    prepared mask (prepared_submask_preserves_b5 mask subset).1

/-- Every one of the 524,287 positive search trials, and index zero as well,
    preserves this fixture's MD4 state through the checked c6 step. -/
theorem prepared_trial_preserves_through_c6 (index : Nat) :
    Cryptopals.MD4SecondRound55.secondPrefix (trial prepared index) 7 =
      Cryptopals.MD4SecondRound55.secondPrefix prepared 7 := by
  exact (trial_preserves_through_c6_of_free_shields prepared index
    prepared_free_mask_conditions.1
    prepared_free_mask_conditions.2.1
    prepared_free_mask_conditions.2.2).2

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prepared_fails_tail : tailAccepted prepared = false := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem first_six_fail :
    ([1, 2, 3, 4, 5, 6] : List Nat).all
      (fun index => !tailAccepted (trial prepared index)) = true := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem seventh_is_first_passing :
    firstPassing prepared [1, 2, 3, 4, 5, 6, 7] = some 7 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem search_starts_with_first_seven :
    searchIndices.take 7 = [1, 2, 3, 4, 5, 6, 7] := by
  unfold searchIndices
  rw [← List.map_take, List.take_range]
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem trial_seven_is_expected : trial prepared 7 = expected := by
  decide +kernel

theorem full_search_selects_seventh :
    search prepared = some (7, expected) := by
  have selected : firstPassing prepared searchIndices = some 7 := by
    rw [← List.take_append_drop 7 searchIndices]
    rw [search_starts_with_first_seven]
    exact first_passing_append_of_some prepared
      [1, 2, 3, 4, 5, 6, 7] (searchIndices.drop 7) 7
      seventh_is_first_passing
  simp [search, selected, trial_seven_is_expected]

def expectedLeft : List Word :=
  [0x348b9d36, 0x6e2dfca0, 0xb5b88fc3, 0x1c90be5e,
   0x15a6433d, 0x9e4d90a9, 0x44f39aca, 0x1b36925f,
   0x0988bec8, 0xcbf55759, 0x06ab3396, 0xa1a17bdb,
   0x9e5ba5af, 0x59606463, 0x3084fa82, 0xbee908a5]

def expectedRight : List Word :=
  [0x348b9d36, 0xee2dfca0, 0x25b88fc3, 0x1c90be5e,
   0x15a6433d, 0x9e4d90a9, 0x44f39aca, 0x1b36925f,
   0x0988bec8, 0xcbf55759, 0x06ab3396, 0xa1a17bdb,
   0x9e5aa5af, 0x59606463, 0x3084fa82, 0xbee908a5]

theorem expected_block_words : expected.toList = expectedLeft := by decide

theorem expected_partner_words :
    Cryptopals.MD4Collision.applyWangDifferential expectedLeft =
      expectedRight := by decide

theorem expected_messages_distinct :
    Cryptopals.MD4Collision.message expectedLeft ≠
      Cryptopals.MD4Collision.message expectedRight := by decide

def expectedDigest : Cryptopals.MD4.State :=
  ⟨#[0x7e604c87, 0xd1cd0944, 0x5cddd5c9, 0xafe03d2f], by rfl⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem expected_digest_collision :
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message expectedLeft) =
        expectedDigest ∧
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message expectedRight) =
        expectedDigest := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem expected_satisfies_path :
    Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds expected) = true := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem expected_is_accepted_pair : acceptedPair expected := by
  unfold acceptedPair
  rw [expected_block_words, expected_partner_words]
  exact ⟨expected_satisfies_path, expected_messages_distinct,
    expected_digest_collision.1.trans expected_digest_collision.2.symm⟩

theorem fallback_checked_selection :
    checkedSelection prepared = some (7, expected) := by
  have checked := checked_trial_complete_if_first_is_valid prepared
    7 expected full_search_selects_seventh expected_is_accepted_pair
  simpa only [checkedSelection, prepared_fails_tail,
    Bool.false_eq_true, ↓reduceIte] using checked

end Cryptopals.MD4NaitoFallback55
