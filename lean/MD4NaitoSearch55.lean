import MD4NaitoThird55
import MD4Path55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSearch55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

/-- Position `c` is the bit tested by the Python/C# inner loop before its
    signed update of the corresponding message-word bit. -/
def selectedInputBits (index : Nat) : List (BitVec 5) :=
  ((List.range 19).zip Cryptopals.MD4NaitoThird55.freeInputBits).filterMap
    fun (position, bit) => if index.testBit position then some bit else none

theorem zero_selects_no_bits : selectedInputBits 0 = [] := by decide

theorem full_index_selects_all_bits :
    selectedInputBits (2^19 - 1) =
      Cryptopals.MD4NaitoThird55.freeInputBits := by decide +kernel

theorem one_hot_index_selects_one_bit (position : Fin 19) :
    selectedInputBits (2^position.val) =
      [Cryptopals.MD4NaitoThird55.freeInputBits.getD position.val 0] := by
  fin_cases position <;> decide +kernel

private theorem selected_mask_submask_of_each
    (pairs : List (Nat × BitVec 5)) (index : Nat) (allowed : Word)
    (each : ∀ pair ∈ pairs,
      Cryptopals.MD4NaitoThird55.outputMask pair.2 &&& allowed =
        Cryptopals.MD4NaitoThird55.outputMask pair.2) :
    Cryptopals.MD4NaitoThird55.maskOfBits
        (pairs.filterMap fun (position, bit) =>
          if index.testBit position then some bit else none) &&& allowed =
      Cryptopals.MD4NaitoThird55.maskOfBits
        (pairs.filterMap fun (position, bit) =>
          if index.testBit position then some bit else none) := by
  induction pairs with
  | nil => simp [Cryptopals.MD4NaitoThird55.maskOfBits]
  | cons pair rest ih =>
      have head := each pair (List.mem_cons_self)
      have tail : ∀ item ∈ rest,
          Cryptopals.MD4NaitoThird55.outputMask item.2 &&& allowed =
            Cryptopals.MD4NaitoThird55.outputMask item.2 := by
        intro item member
        exact each item (List.mem_cons_of_mem pair member)
      by_cases chosen : index.testBit pair.1
      · simp only [List.filterMap_cons, chosen, ↓reduceIte,
          Cryptopals.MD4NaitoThird55.maskOfBits]
        rw [BitVec.and_comm, Cryptopals.MD4NaitoThird55.mask_and_xor_distrib,
          BitVec.and_comm, head, BitVec.and_comm, ih tail]
      · simpa [List.filterMap_cons, chosen] using ih tail

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
/-- The exact 19-position host enumeration can select only Naito's
    certified free b3 output positions, regardless of its integer index. -/
theorem selected_index_mask_is_free (index : Nat) :
    Cryptopals.MD4NaitoThird55.maskOfBits (selectedInputBits index) &&&
        Cryptopals.MD4NaitoThird55.freeB3Mask =
      Cryptopals.MD4NaitoThird55.maskOfBits (selectedInputBits index) := by
  apply selected_mask_submask_of_each
  decide +kernel

def trial (block : Block) (index : Nat) : Block :=
  Cryptopals.MD4NaitoThird55.naitoIncrementalCandidate block
    (selectedInputBits index)

theorem trial_matches_direct_mask (block : Block) (index : Nat) :
    trial block index =
      Cryptopals.MD4NaitoThird55.naitoMaskedCandidate block
        (Cryptopals.MD4NaitoThird55.maskOfBits (selectedInputBits index)) := by
  exact Cryptopals.MD4NaitoThird55.naito_incremental_candidate_eq_direct
    block (selectedInputBits index)

/-- Under the three sufficient free-bit shields, every indexed trial
    rejoins round one and preserves all second-round states through c6. -/
theorem trial_preserves_through_c6_of_free_shields
    (block : Block) (index : Nat)
    (same : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 11)[1] =
      Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 11)[2])
    (zero : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 13)[1] = 0)
    (ones : Cryptopals.MD4NaitoThird55.freeB3Mask &&&
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 14)[1] =
      Cryptopals.MD4NaitoThird55.freeB3Mask) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial (trial block index) 16 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16 ∧
    Cryptopals.MD4SecondRound55.secondPrefix (trial block index) 7 =
      Cryptopals.MD4SecondRound55.secondPrefix block 7 := by
  let mask := Cryptopals.MD4NaitoThird55.maskOfBits
    (selectedInputBits index)
  have subset : mask &&& Cryptopals.MD4NaitoThird55.freeB3Mask = mask :=
    selected_index_mask_is_free index
  obtain ⟨sameMask, zeroMask, onesMask⟩ :=
    Cryptopals.MD4NaitoThird55.free_conditions_for_submask
      mask Cryptopals.MD4NaitoThird55.freeB3Mask
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[2]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 13)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 14)[1]
      subset same zero ones
  have first := Cryptopals.MD4NaitoThird55.naito_candidate_preserves_first_round
    block mask sameMask zeroMask onesMask
  rw [trial_matches_direct_mask]
  exact ⟨first,
    Cryptopals.MD4NaitoThird55.naito_candidate_preserves_through_c6
      block mask first⟩

/-- The host tests b9[31] and a10[31] after each 19-bit trial. -/
def tailAccepted (block : Block) : Bool :=
  (Cryptopals.MD4Path55.stepWord block 35).getLsbD 31 &&
    (Cryptopals.MD4Path55.stepWord block 36).getLsbD 31

/-- The search's two sign tests are precisely the final two entries of the
    implemented Wang/Naito path, following the 124 earlier conditions. -/
theorem path_splits_at_naito_tail :
    Cryptopals.MD4Path55.allConditions =
      Cryptopals.MD4Path55.allConditions.take 124 ++
        [⟨35, 31, false, 49, 0⟩, ⟨36, 31, false, 49, 0⟩] := by
  rfl

theorem full_path_iff_prefix_and_tail (block : Block) :
    Cryptopals.MD4Path55.allConditions.all
        (Cryptopals.MD4Path55.holds block) = true ↔
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds block) = true ∧
      tailAccepted block = true := by
  conv_lhs => rw [path_splits_at_naito_tail, List.all_append]
  simp [tailAccepted, Cryptopals.MD4Path55.holds,
    Cryptopals.MD4Path55.stepWord]

def searchIndices : List Nat :=
  (List.range (2^19 - 1)).map Nat.succ

theorem search_index_count : searchIndices.length = 2^19 - 1 := by
  simp [searchIndices]

theorem index_in_search_iff (index : Nat) :
    index ∈ searchIndices ↔ 1 ≤ index ∧ index < 2^19 := by
  constructor
  · intro present
    obtain ⟨prior, inRange, equal⟩ := List.mem_map.mp present
    simp only [List.mem_range] at inRange
    omega
  · rintro ⟨positive, within⟩
    apply List.mem_map.mpr
    refine ⟨index - 1, ?_, ?_⟩
    · simp only [List.mem_range]
      omega
    · omega

/-- Return the first passing index, without constructing a list of 524287
    candidate message blocks. -/
def firstPassing (block : Block) : List Nat → Option Nat
  | [] => none
  | index :: rest =>
      if tailAccepted (trial block index) then some index
      else firstPassing block rest

theorem first_passing_sound (block : Block) (indices : List Nat)
    (index : Nat) (found : firstPassing block indices = some index) :
    index ∈ indices ∧ tailAccepted (trial block index) = true := by
  induction indices with
  | nil => simp [firstPassing] at found
  | cons head rest ih =>
      by_cases passed : tailAccepted (trial block head) = true
      · simp only [firstPassing, passed, ↓reduceIte] at found
        cases found
        exact ⟨List.mem_cons_self, passed⟩
      · have failed : tailAccepted (trial block head) = false := by
          cases value : tailAccepted (trial block head) <;> simp_all
        simp only [firstPassing, failed, Bool.false_eq_true,
          ↓reduceIte] at found
        obtain ⟨member, accepted⟩ := ih found
        exact ⟨List.mem_cons_of_mem head member, accepted⟩

theorem first_passing_complete (block : Block) (indices : List Nat)
    (witness : Nat) (member : witness ∈ indices)
    (accepted : tailAccepted (trial block witness) = true) :
    firstPassing block indices ≠ none := by
  induction indices with
  | nil => simp at member
  | cons head rest ih =>
      by_cases passed : tailAccepted (trial block head) = true
      · simp [firstPassing, passed]
      · have failed : tailAccepted (trial block head) = false := by
          cases value : tailAccepted (trial block head) <;> simp_all
        have inRest : witness ∈ rest := by
          rcases List.mem_cons.mp member with same | later
          · subst witness
            exact False.elim (passed accepted)
          · exact later
        simpa [firstPassing, failed] using ih inRest

theorem first_passing_append_of_some (block : Block)
    (headIndices tailIndices : List Nat) (index : Nat)
    (found : firstPassing block headIndices = some index) :
    firstPassing block (headIndices ++ tailIndices) = some index := by
  induction headIndices with
  | nil => simp [firstPassing] at found
  | cons head rest ih =>
      by_cases passed : tailAccepted (trial block head) = true
      · simp [firstPassing, passed] at found ⊢
        exact found
      · have failed : tailAccepted (trial block head) = false := by
          cases value : tailAccepted (trial block head) <;> simp_all
        simpa [firstPassing, failed] using ih (by
          simpa [firstPassing, failed] using found)

def search (block : Block) : Option (Nat × Block) :=
  (firstPassing block searchIndices).map fun index =>
    (index, trial block index)

theorem search_sound (block : Block) (index : Nat) (candidate : Block)
    (found : search block = some (index, candidate)) :
    1 ≤ index ∧ index < 2^19 ∧
      candidate = trial block index ∧
      tailAccepted candidate = true := by
  unfold search at found
  cases chosen : firstPassing block searchIndices with
  | none => simp [chosen] at found
  | some actual =>
      simp only [chosen, Option.map_some, Option.some.injEq,
        Prod.mk.injEq] at found
      obtain ⟨indexEq, candidateEq⟩ := found
      subst index
      subst candidate
      obtain ⟨member, accepted⟩ :=
        first_passing_sound block searchIndices actual chosen
      exact ⟨(index_in_search_iff actual).1 member |>.1,
        (index_in_search_iff actual).1 member |>.2, rfl, accepted⟩

theorem search_complete_if_passing_trial_exists (block : Block)
    (witness : Nat) (positive : 1 ≤ witness)
    (within : witness < 2^19)
    (accepted : tailAccepted (trial block witness) = true) :
    ∃ result, search block = some result := by
  have notNone := first_passing_complete block searchIndices witness
    ((index_in_search_iff witness).2 ⟨positive, within⟩) accepted
  cases chosen : firstPassing block searchIndices with
  | none => exact False.elim (notNone chosen)
  | some actual => exact ⟨(actual, trial block actual), by simp [search, chosen]⟩

/-- The outer generator accepts only a full-path, distinct, digest-equal
    partner of the first inner-search candidate. -/
def acceptedPair (candidate : Block) : Prop :=
  let left := Cryptopals.MD4Collision.message candidate.toList
  let right := Cryptopals.MD4Collision.message
    (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)
  Cryptopals.MD4Path55.allConditions.all
    (Cryptopals.MD4Path55.holds candidate) = true ∧
    left ≠ right ∧
    Cryptopals.MD4.digest left = Cryptopals.MD4.digest right

instance (candidate : Block) : Decidable (acceptedPair candidate) := by
  unfold acceptedPair
  infer_instance

def checkedSearch (block : Block) (accept : Block → Bool) :
    Option (Nat × Block) :=
  (search block).bind fun result =>
    if accept result.2 then some result else none

theorem checked_search_sound (block : Block) (accept : Block → Bool)
    (index : Nat) (candidate : Block)
    (found : checkedSearch block accept = some (index, candidate)) :
    1 ≤ index ∧ index < 2^19 ∧
      candidate = trial block index ∧
      tailAccepted candidate = true ∧
      accept candidate = true := by
  unfold checkedSearch at found
  cases selected : search block with
  | none => simp [selected] at found
  | some result =>
      have reduced :
          (if accept result.2 then some result else none) =
            some (index, candidate) := by
        simpa only [selected, Option.bind_some] using found
      by_cases passed : accept result.2 = true
      · simp only [passed, ↓reduceIte, Option.some.injEq] at reduced
        subst result
        obtain ⟨positive, within, exactTrial, tail⟩ :=
          search_sound block index candidate selected
        exact ⟨positive, within, exactTrial, tail, passed⟩
      · have failed : accept result.2 = false := by
          cases value : accept result.2 <;> simp_all
        simp [failed] at reduced

theorem checked_search_complete_if_first_is_valid
    (block : Block) (accept : Block → Bool)
    (index : Nat) (candidate : Block)
    (selected : search block = some (index, candidate))
    (verified : accept candidate = true) :
    checkedSearch block accept = some (index, candidate) := by
  simp only [checkedSearch, selected, Option.bind_some,
    verified, ↓reduceIte]

def verifiedPair (candidate : Block) : Bool :=
  decide (acceptedPair candidate)

theorem verified_pair_sound (candidate : Block)
    (accepted : verifiedPair candidate = true) :
    acceptedPair candidate := by
  exact of_decide_eq_true accepted

def checkedTrial (block : Block) : Option (Nat × Block) :=
  checkedSearch block verifiedPair

theorem checked_trial_sound (block : Block) (index : Nat)
    (candidate : Block)
    (found : checkedTrial block = some (index, candidate)) :
    1 ≤ index ∧ index < 2^19 ∧
      candidate = trial block index ∧
      tailAccepted candidate = true ∧
      acceptedPair candidate := by
  obtain ⟨positive, within, exactTrial, tail, verified⟩ :=
    checked_search_sound block verifiedPair index candidate found
  exact ⟨positive, within, exactTrial, tail,
    verified_pair_sound candidate verified⟩

theorem checked_trial_complete_if_first_is_valid (block : Block)
    (index : Nat) (candidate : Block)
    (selected : search block = some (index, candidate))
    (valid : acceptedPair candidate) :
    checkedTrial block = some (index, candidate) := by
  exact checked_search_complete_if_first_is_valid
    block verifiedPair index candidate selected
      (by exact decide_eq_true valid)

theorem checked_trial_returns_collision (block : Block)
    (index : Nat) (candidate : Block)
    (found : checkedTrial block = some (index, candidate)) :
    let left := Cryptopals.MD4Collision.message candidate.toList
    let right := Cryptopals.MD4Collision.message
      (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)
    Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds candidate) = true ∧
      left ≠ right ∧
      Cryptopals.MD4.digest left = Cryptopals.MD4.digest right := by
  exact (checked_trial_sound block index candidate found).2.2.2.2

/-- The production modifier checks the unpermuted block first. Only when
    that tail fails does it enter the 19-bit loop. Index zero denotes the
    early branch and positive indices denote inner-search trials. -/
def selectCandidate (block : Block) : Option (Nat × Block) :=
  if tailAccepted block then some (0, block) else search block

theorem select_candidate_sound (block : Block) (index : Nat)
    (candidate : Block)
    (selected : selectCandidate block = some (index, candidate)) :
    (index = 0 ∧ candidate = block ∨
      1 ≤ index ∧ index < 2^19 ∧ candidate = trial block index) ∧
      tailAccepted candidate = true := by
  by_cases early : tailAccepted block = true
  · simp only [selectCandidate, early, ↓reduceIte,
      Option.some.injEq, Prod.mk.injEq] at selected
    obtain ⟨sameIndex, sameBlock⟩ := selected.symm
    subst index
    subst candidate
    exact ⟨Or.inl ⟨rfl, rfl⟩, early⟩
  · have late : tailAccepted block = false := by
      cases value : tailAccepted block <;> simp_all
    have fromSearch : search block = some (index, candidate) := by
      simpa only [selectCandidate, late, Bool.false_eq_true,
        ↓reduceIte] using selected
    obtain ⟨positive, within, exactTrial, passed⟩ :=
      search_sound block index candidate fromSearch
    exact ⟨Or.inr ⟨positive, within, exactTrial⟩, passed⟩

def checkedSelection (block : Block) : Option (Nat × Block) :=
  if tailAccepted block then
    if verifiedPair block then some (0, block) else none
  else checkedTrial block

/-- The verifier acts on the first tail-passing candidate only. In
    particular, rejecting that candidate does not resume the mask search. -/
theorem checked_selection_eq_filter (block : Block) :
    checkedSelection block =
      (selectCandidate block).bind fun result =>
        if verifiedPair result.2 then some result else none := by
  by_cases early : tailAccepted block = true
  · simp [checkedSelection, selectCandidate, early]
  · have late : tailAccepted block = false := by
      cases value : tailAccepted block <;> simp_all
    simp [checkedSelection, selectCandidate, checkedTrial, checkedSearch, late]

theorem checked_selection_of_selected (block : Block)
    (index : Nat) (candidate : Block)
    (selected : selectCandidate block = some (index, candidate)) :
    checkedSelection block =
      if verifiedPair candidate then some (index, candidate) else none := by
  rw [checked_selection_eq_filter, selected]
  rfl

theorem checked_selection_iff_selected_and_verified (block : Block)
    (index : Nat) (candidate : Block) :
    checkedSelection block = some (index, candidate) ↔
      selectCandidate block = some (index, candidate) ∧
        acceptedPair candidate := by
  constructor
  · intro found
    rw [checked_selection_eq_filter] at found
    cases selected : selectCandidate block with
    | none => simp [selected] at found
    | some result =>
        by_cases verified : verifiedPair result.2 = true
        · simp [selected, verified] at found
          subst result
          exact ⟨rfl, verified_pair_sound candidate verified⟩
        · have rejected : verifiedPair result.2 = false := by
            cases value : verifiedPair result.2 <;> simp_all
          simp [selected, rejected] at found
  · rintro ⟨selected, accepted⟩
    rw [checked_selection_of_selected block index candidate selected]
    simp [verifiedPair, decide_eq_true accepted]

theorem checked_selection_sound (block : Block) (index : Nat)
    (candidate : Block)
    (found : checkedSelection block = some (index, candidate)) :
    (index = 0 ∧ candidate = block ∨
      1 ≤ index ∧ index < 2^19 ∧ candidate = trial block index) ∧
      tailAccepted candidate = true ∧ acceptedPair candidate := by
  by_cases early : tailAccepted block = true
  · by_cases verified : verifiedPair block = true
    · simp only [checkedSelection, early, verified, ↓reduceIte,
        Option.some.injEq, Prod.mk.injEq] at found
      obtain ⟨sameIndex, sameBlock⟩ := found.symm
      subst index
      subst candidate
      exact ⟨Or.inl ⟨rfl, rfl⟩, early,
        verified_pair_sound block verified⟩
    · have rejected : verifiedPair block = false := by
        cases value : verifiedPair block <;> simp_all
      simp [checkedSelection, early, rejected] at found
  · have late : tailAccepted block = false := by
      cases value : tailAccepted block <;> simp_all
    have fromSearch : checkedTrial block = some (index, candidate) := by
      simpa only [checkedSelection, late, Bool.false_eq_true,
        ↓reduceIte] using found
    obtain ⟨positive, within, exactTrial, passed, accepted⟩ :=
      checked_trial_sound block index candidate fromSearch
    exact ⟨Or.inr ⟨positive, within, exactTrial⟩, passed, accepted⟩

theorem checked_selection_returns_collision (block : Block)
    (index : Nat) (candidate : Block)
    (found : checkedSelection block = some (index, candidate)) :
    let left := Cryptopals.MD4Collision.message candidate.toList
    let right := Cryptopals.MD4Collision.message
      (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)
    Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds candidate) = true ∧
      left ≠ right ∧
      Cryptopals.MD4.digest left = Cryptopals.MD4.digest right := by
  exact (checked_selection_sound block index candidate found).2.2

/-- The independently certified generated collision passes the same full-path
    and digest filter used at the end of the host search. -/
theorem generated_block_accepted_pair :
    acceptedPair Cryptopals.MD4Path55.generatedBlock := by
  unfold acceptedPair
  rw [Cryptopals.MD4Path55.generated_block_matches_words,
    Cryptopals.MD4Generated55.generated_partner_is_differential]
  exact ⟨Cryptopals.MD4Path55.generated_collision_satisfies_implemented_path,
    Cryptopals.MD4Generated55.generated_messages_distinct,
    Cryptopals.MD4Generated55.generated_fixture_collision.1.trans
      Cryptopals.MD4Generated55.generated_fixture_collision.2.symm⟩

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem generated_block_passes_tail :
    tailAccepted Cryptopals.MD4Path55.generatedBlock = true := by
  decide +kernel

theorem generated_block_checked_selection :
    checkedSelection Cryptopals.MD4Path55.generatedBlock =
      some (0, Cryptopals.MD4Path55.generatedBlock) := by
  simp [checkedSelection, generated_block_passes_tail, verifiedPair,
    generated_block_accepted_pair]

end Cryptopals.MD4NaitoSearch55
