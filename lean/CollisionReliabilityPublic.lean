import CollisionRequestExpandable

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionReliabilityPublic

open CollisionJouxController

def indexedInputs (blocks : List Block) (count : Nat) (size : blocks.length = count) : Fin count → Block :=
  fun index => blocks[index.val]'(by rw [size]; exact index.isLt)

theorem indexed_input_member (blocks : List Block) (count : Nat) (size : blocks.length = count)
    (index : Fin count) : indexedInputs blocks count size index ∈ blocks :=
  List.getElem_mem _

theorem indexed_inputs_forall (blocks : List Block) (count : Nat) (size : blocks.length = count)
    (property : Block → Prop) :
    (∀ block ∈ blocks, property block) ↔ ∀ index, property (indexedInputs blocks count size index) := by
  constructor
  · intro holds index
    exact holds _ (indexed_input_member blocks count size index)
  · intro holds block member
    obtain ⟨index, within, same⟩ := List.mem_iff_getElem.mp member
    subst block
    exact holds ⟨index, by omega⟩

theorem indexed_inputs_injective (blocks : List Block) (count : Nat) (size : blocks.length = count)
    (unique : blocks.Nodup) : Function.Injective (indexedInputs blocks count size) := by
  intro first second same
  apply Fin.ext
  exact unique.getElem_inj_iff.mp same

/-- A reached bridge request contains the actual state, occupied target
set and candidate list, rather than a supplied per-request error bound. -/
structure BridgeContext (population : Nat) where
  state : Fin population
  targets : Finset (Fin population)
  positive : 0 < targets.card
  candidates : List Block
  size : candidates.length = CollisionBridgeProbability.trials population targets
deriving DecidableEq

abbrev BridgeTape (population : Nat) (context : BridgeContext population) :=
  Fin (CollisionBridgeProbability.trials population context.targets) → Fin population

def bridgeObserved (population : Nat) (compress : Fin population → Block → Fin population)
    (context : BridgeContext population) : BridgeTape population context :=
  fun index => compress context.state
    (indexedInputs context.candidates (CollisionBridgeProbability.trials population context.targets) context.size index)

def bridgeBad (population : Nat) (context : BridgeContext population) (tape : BridgeTape population context) : Bool :=
  decide (∀ index, tape index ∉ context.targets)

theorem bridge_bad_iff (population : Nat) (compress : Fin population → Block → Fin population)
    (context : BridgeContext population) :
    bridgeBad population context (bridgeObserved population compress context) = true ↔
      ∀ block ∈ context.candidates, compress context.state block ∉ context.targets := by
  constructor
  · intro failed
    have misses : ∀ index, bridgeObserved population compress context index ∉ context.targets :=
      of_decide_eq_true failed
    exact (indexed_inputs_forall context.candidates _ context.size _).mpr misses
  · intro misses
    exact decide_eq_true ((indexed_inputs_forall context.candidates _ context.size _).mp misses)

theorem bridge_local_bound (population : Nat) (positivePopulation : 0 < population)
    (context : BridgeContext population) :
    Fintype.card {tape : BridgeTape population context // bridgeBad population context tape = true} * 2 ^ 138 ≤
      Fintype.card (BridgeTape population context) := by
  let equivalence : {tape : BridgeTape population context // bridgeBad population context tape = true} ≃
      {tape : BridgeTape population context // ∀ index, tape index ∉ context.targets} :=
    Equiv.subtypeEquivRight (fun _ => by simp only [bridgeBad, decide_eq_true_eq])
  rw [Fintype.card_congr equivalence]
  exact CollisionBridgeProbability.bridge_count_bound population positivePopulation context.targets context.positive

variable {Universe : Type} [Fintype Universe]

def bridgeEvent (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (context : Universe → Option (BridgeContext population)) : Finset Universe :=
  CollisionRequestProtocol.requestEvent context (BridgeTape population)
    (fun value sample => bridgeObserved population (compress sample) value) (bridgeBad population)

theorem bridge_event_iff (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (context : Universe → Option (BridgeContext population)) (sample : Universe) :
    sample ∈ bridgeEvent population compress context ↔
      ∃ value, context sample = some value ∧
        ∀ block ∈ value.candidates, compress sample value.state block ∉ value.targets := by
  constructor
  · intro member
    cases reached : context sample with
    | none => simp [bridgeEvent, CollisionRequestProtocol.requestEvent, reached] at member
    | some value =>
        have bad : bridgeBad population value (bridgeObserved population (compress sample) value) = true := by
          simpa [bridgeEvent, CollisionRequestProtocol.requestEvent, reached] using member
        exact ⟨value, rfl, (bridge_bad_iff population (compress sample) value).mp bad⟩
  · rintro ⟨value, reached, misses⟩
    have bad := (bridge_bad_iff population (compress sample) value).mpr misses
    simpa [bridgeEvent, CollisionRequestProtocol.requestEvent, reached] using bad

/-- Conditional uniform fresh coordinates on the actual reached bridge
fiber. This is a distribution premise, not a numeric tail premise. -/
structure BridgeFreshModel (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (context : Universe → Option (BridgeContext population)) where
  Rest : BridgeContext population → Type
  finite : ∀ value, Fintype (Rest value)
  split : ∀ value, {sample : Universe // context sample = some value} ≃
    (BridgeTape population value × Rest value)
  coordinates : ∀ value sample, (split value sample).1 = bridgeObserved population (compress sample.val) value

theorem bridge_model_bound (population : Nat) (positivePopulation : 0 < population)
    (compress : Universe → Fin population → Block → Fin population)
    (context : Universe → Option (BridgeContext population))
    (model : BridgeFreshModel population compress context) :
    (bridgeEvent population compress context).card * 2 ^ 138 ≤ Fintype.card Universe := by
  let : ∀ value, Fintype (model.Rest value) := model.finite
  apply CollisionRequestProtocol.request_event_bound context (BridgeTape population) model.Rest
    (fun value sample => bridgeObserved population (compress sample) value) (bridgeBad population)
    model.split model.coordinates (2 ^ 138)
  intro value _
  exact bridge_local_bound population positivePopulation value

theorem whole_count_bound [DecidableEq Universe] (bad offline online : Finset Universe)
    (covered : bad ⊆ offline ∪ online)
    (offlineBound : offline.card * 2 ^ 138 ≤ 1023 * Fintype.card Universe)
    (onlineBound : online.card * 2 ^ 138 ≤ Fintype.card Universe) :
    bad.card * 2 ^ 128 ≤ Fintype.card Universe := by
  have scaled : bad.card * 2 ^ 138 ≤ 1024 * Fintype.card Universe := calc
    _ ≤ (offline ∪ online).card * 2 ^ 138 := Nat.mul_le_mul_right _ (Finset.card_le_card covered)
    _ ≤ (offline.card + online.card) * 2 ^ 138 := Nat.mul_le_mul_right _ (Finset.card_union_le offline online)
    _ = offline.card * 2 ^ 138 + online.card * 2 ^ 138 := Nat.add_mul _ _ _
    _ ≤ 1023 * Fintype.card Universe + Fintype.card Universe := add_le_add offlineBound onlineBound
    _ = _ := by omega
  have factor : (2 : Nat) ^ 138 = 1024 * 2 ^ 128 := by decide +kernel
  rw [factor] at scaled
  have cancelled : 1024 * (bad.card * 2 ^ 128) ≤ 1024 * Fintype.card Universe := by
    simpa only [Nat.mul_left_comm, Nat.mul_assoc] using scaled
  exact Nat.le_of_mul_le_mul_left cancelled (by decide)

theorem count_probability [Nonempty Universe] (bad : Finset Universe)
    (bound : bad.card * 2 ^ 128 ≤ Fintype.card Universe) :
    (bad.card : Rat) / (Fintype.card Universe : Rat) ≤ 1 / (2 : Rat) ^ 128 := by
  have denominator : (0 : Rat) < (Fintype.card Universe : Rat) := by
    exact_mod_cast Fintype.card_pos
  have security : (0 : Rat) < (2 : Rat) ^ 128 := by
    exact_mod_cast (Nat.pow_pos (by decide) : 0 < 2 ^ 128)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast bound

theorem leaf_targets_positive (population depth : Nat) (leaves : List (Fin population))
    (size : leaves.length = 2 ^ depth) : 0 < leaves.toFinset.card := by
  cases leaves with
  | nil =>
      have positive := Nat.two_pow_pos depth
      simp only [List.length_nil] at size
      omega
  | cons leaf rest => exact Finset.card_pos.mpr ⟨leaf, by simp⟩

def herdingCandidates (population : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) : List Block :=
  CollisionFreshAllocation.manualBlocks 80 prefixBlocks (CollisionBridgeProbability.trials population leaves.toFinset)

theorem herding_candidate_width (population : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :
    CollisionByteMessages.UniformWidth 16 (herdingCandidates population leaves prefixBlocks) := by
  simpa only [herdingCandidates, CollisionFreshAllocation.manual_blocks_equivalent] using
    (CollisionFreshAllocation.blocks_width_domain 80 prefixBlocks.toFinset
      (CollisionBridgeProbability.trials population leaves.toFinset)).1

def herdingPrepared (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64) :
    BridgeContext population where
  state := Joux.iterate compress initial prefixBlocks
  targets := leaves.toFinset
  positive := leaf_targets_positive population depth leaves size
  candidates := herdingCandidates population leaves prefixBlocks
  size := (CollisionRequestProtocol.prefix_allocation compress initial prefixBlocks depth _ paddingFits (by
    rw [← sourceSize]
    exact CollisionBridgeProbability.trials_cap population leaves.toFinset
      (leaf_targets_positive population depth leaves size))).1

theorem herding_candidate_freshness (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64) :
    (herdingCandidates population leaves prefixBlocks).Nodup ∧
      CollisionByteMessages.UniformWidth 16 (herdingCandidates population leaves prefixBlocks) ∧
      ∀ state block, block ∈ herdingCandidates population leaves prefixBlocks →
        (state, block) ∉ CollisionRequestProtocol.prefixQueries compress initial prefixBlocks := by
  have allocated := CollisionRequestProtocol.prefix_allocation compress initial prefixBlocks depth
    (CollisionBridgeProbability.trials population leaves.toFinset) paddingFits (by
      rw [← sourceSize]
      exact CollisionBridgeProbability.trials_cap population leaves.toFinset
        (leaf_targets_positive population depth leaves size))
  exact ⟨allocated.2.1, allocated.2.2.1, allocated.2.2.2.2⟩

def herdingContext (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64) :
    Option (BridgeContext population) :=
  (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160)
    depth leaves 0).outcome.map (fun _ => herdingPrepared population sourceSize compress initial depth leaves size prefixBlocks paddingFits)

theorem herding_bridge_event_iff (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (sample : Universe) :
    sample ∈ bridgeEvent population compress
      (fun value => herdingContext population sourceSize (compress value) initial depth leaves size prefixBlocks paddingFits) ↔
    ∃ diamond, (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 32 160)
      depth leaves 0).outcome = some diamond ∧
      (CollisionHerdingController.bridge (compress sample) Fin.val initial prefixBlocks leaves
        (herdingCandidates population leaves prefixBlocks)).hit = none := by
  rw [bridge_event_iff]
  cases built : (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 32 160)
      depth leaves 0).outcome with
  | none =>
      constructor
      · rintro ⟨value, reached, _⟩
        unfold herdingContext at reached
        rw [built] at reached
        cases reached
      · rintro ⟨diamond, returned, _⟩
        cases returned
  | some diamond =>
      simp only [herdingContext, built, Option.map_some, Option.some.injEq]
      constructor
      · rintro ⟨value, rfl, misses⟩
        refine ⟨diamond, rfl, ?_⟩
        apply (CollisionHerdingController.bridge_failure_iff (compress sample) Fin.val Fin.val_injective
          initial prefixBlocks leaves _).mpr
        simpa only [herdingPrepared, List.mem_toFinset] using misses
      · rintro ⟨other, rfl, failed⟩
        refine ⟨_, rfl, ?_⟩
        have misses := (CollisionHerdingController.bridge_failure_iff (compress sample) Fin.val Fin.val_injective
          initial prefixBlocks leaves _).mp failed
        simpa only [herdingPrepared, List.mem_toFinset] using misses

noncomputable def wrongOrNone {Value : Type} (run : Universe → Option Value)
    (correct : Universe → Value → Prop) : Finset Universe := by
  classical
  exact Finset.univ.filter (fun sample => match run sample with
    | none => True
    | some result => ¬ correct sample result)

theorem wrong_or_none_iff {Value : Type} (run : Universe → Option Value)
    (correct : Universe → Value → Prop)
    (sound : ∀ sample result, run sample = some result → correct sample result) (sample : Universe) :
    sample ∈ wrongOrNone run correct ↔ run sample = none := by
  classical
  cases returned : run sample with
  | none => simp [wrongOrNone, returned]
  | some result =>
      have valid := sound sample result returned
      simp [wrongOrNone, returned, valid]

def herdingRun (population : Nat) (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :
    Option (CollisionDiamondController.Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population)) :=
  match (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome with
  | none => none
  | some diamond =>
      (CollisionHerdingController.reveal compress Fin.val initial leaves diamond prefixBlocks
        (herdingCandidates population leaves prefixBlocks)).outcome.toOption.map (fun prediction => (diamond, prediction))

theorem herding_returned (population : Nat) (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block)
    (result : CollisionDiamondController.Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population))
    (returned : herdingRun population compress initial depth leaves prefixBlocks = some result) :
    (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome = some result.1 ∧
      (CollisionHerdingController.reveal compress Fin.val initial leaves result.1 prefixBlocks
        (herdingCandidates population leaves prefixBlocks)).outcome = .ok result.2 := by
  cases built : (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome with
  | none =>
      simp only [herdingRun, built] at returned
      cases returned
  | some diamond =>
      cases revealed : (CollisionHerdingController.reveal compress Fin.val initial leaves diamond prefixBlocks
          (herdingCandidates population leaves prefixBlocks)).outcome with
      | error failure =>
          simp only [herdingRun, built, revealed, Except.toOption, Option.map_none] at returned
          cases returned
      | ok prediction =>
          have same : (diamond, prediction) = result := by
            simpa only [herdingRun, built, revealed, Except.toOption, Option.map_some, Option.some.injEq] using returned
          subst result
          exact ⟨rfl, revealed⟩

theorem herding_no_result_iff (population : Nat) (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) :
    herdingRun population compress initial depth leaves prefixBlocks = none ↔
      (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome = none ∨
      ∃ diamond, (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome = some diamond ∧
        (CollisionHerdingController.bridge compress Fin.val initial prefixBlocks leaves
          (herdingCandidates population leaves prefixBlocks)).hit = none := by
  cases built : (CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0).outcome with
  | none => simp only [herdingRun, built, true_or]
  | some diamond =>
      simp only [Option.some_ne_none, false_or, Option.some.injEq]
      constructor
      · intro empty
        cases found : (CollisionHerdingController.bridge compress Fin.val initial prefixBlocks leaves
            (herdingCandidates population leaves prefixBlocks)).hit with
        | none => exact ⟨diamond, rfl, rfl⟩
        | some pair =>
            obtain ⟨prediction, revealed, _⟩ := CollisionRetryDiamond.reveal_on_retry_hit compress _
              (CollisionRetryDiamond.scoped_choice_sound population 23 compress 32 160) Fin.val Fin.val_injective
              depth initial leaves diamond built prefixBlocks _ pair.1 pair.2 found
            simp only [herdingRun, built, revealed, Except.toOption, Option.map_some] at empty
            cases empty
      · rintro ⟨other, rfl, failed⟩
        simp only [herdingRun, built, CollisionHerdingController.reveal, failed, Except.toOption, Option.map_none]

theorem reveal_returned_shape {State : Type} [DecidableEq State] (compress : State → Block → State)
    (encode : State → Nat) (initial : State) (leaves : List State) (diamond : CollisionDiamondController.Diamond State)
    (prefixBlocks candidates : List Block) (prediction : CollisionHerdingController.Prediction State)
    (returned : (CollisionHerdingController.reveal compress encode initial leaves diamond prefixBlocks candidates).outcome = .ok prediction) :
    ∃ leaf block path,
      (CollisionHerdingController.bridge compress encode initial prefixBlocks leaves candidates).hit = some (leaf, block) ∧
      CollisionDiamondPaths.read encode diamond.levels leaf = some (path, diamond.root) ∧
      prediction = ⟨prefixBlocks ++ [block] ++ path,
        CollisionHerdingController.commitment compress diamond prefixBlocks.length, leaf, block,
        prefixBlocks.length + 1 + diamond.levels.length⟩ := by
  dsimp only [CollisionHerdingController.reveal] at returned
  split at returned
  · cases returned
  · rename_i leaf block found
    split at returned
    · cases returned
    · rename_i path last saved
      split at returned
      · cases returned
      · rename_i rootEqual
        have same : last = diamond.root := not_not.mp rootEqual
        subst last
        split at returned
        · cases returned
        · split at returned
          · cases returned
          · exact ⟨leaf, block, path, found, saved, (Except.ok.inj returned).symm⟩

def HerdingCorrect (population : Nat) (compress : Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (prefixBlocks : List Block)
    (result : CollisionDiamondController.Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population)) : Prop :=
  result.2.revealed.length = prefixBlocks.length + 1 + depth ∧
    result.2.totalBlocks = prefixBlocks.length + 1 + depth ∧
    result.2.commitment = CollisionHerdingController.commitment compress result.1 prefixBlocks.length ∧
    Joux.iterate compress initial (result.2.revealed ++ CollisionHerdingController.padding result.2.revealed.length) = result.2.commitment ∧
    (∃ path, result.2.revealed = prefixBlocks ++ [result.2.bridgeBlock] ++ path ∧ path.length = depth ∧
      CollisionByteMessages.UniformWidth 16 path) ∧
    (CollisionByteMessages.UniformWidth 16 prefixBlocks →
      result.2.revealed.flatten.length = 16 * (prefixBlocks.length + 1 + depth) ∧
      prefixBlocks.flatten <+: result.2.revealed.flatten)

theorem herding_run_correct (population : Nat) (compress : Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block)
    (result : CollisionDiamondController.Diamond (Fin population) × CollisionHerdingController.Prediction (Fin population))
    (returned : herdingRun population compress initial depth leaves prefixBlocks = some result) :
    HerdingCorrect population compress initial depth prefixBlocks result := by
  obtain ⟨built, revealed⟩ := herding_returned population compress initial depth leaves prefixBlocks result returned
  obtain ⟨leaf, block, path, found, saved, shape⟩ := reveal_returned_shape compress Fin.val initial leaves result.1 prefixBlocks _ result.2 revealed
  have sound := CollisionRetryDiamond.scoped_choice_sound population 23 compress 32 160
  have member := (CollisionHerdingController.bridge_sound compress Fin.val Fin.val_injective initial prefixBlocks leaves _ leaf block found).1
  obtain ⟨otherPath, otherSaved, count, width, _⟩ := CollisionRetryDiamond.built_path compress _ sound Fin.val Fin.val_injective
    depth leaves 0 result.1 built leaf member
  have same : path = otherPath := (Prod.mk.inj (Option.some.inj (saved.symm.trans otherSaved))).1
  subst otherPath
  obtain ⟨other, otherRevealed, length, commitment, digest⟩ := CollisionRetryDiamond.reveal_on_retry_hit compress _ sound
    Fin.val Fin.val_injective depth initial leaves result.1 built prefixBlocks _ leaf block found
  have equal : other = result.2 := Except.ok.inj (otherRevealed.symm.trans revealed)
  subst other
  have levels := (CollisionRetryDiamond.build_certified compress _ sound depth leaves 0 result.1 built).1
  refine ⟨length, ?_, commitment, digest, ⟨path, ?_, count, width⟩, ?_⟩
  · rw [shape]
    simpa only using congrArg (fun n => prefixBlocks.length + 1 + n) levels
  · rw [shape]
  · intro prefixWidth
    have blockIn := (CollisionHerdingController.bridge_sound compress Fin.val Fin.val_injective
      initial prefixBlocks leaves _ leaf block found).2.1
    have blockWidth := herding_candidate_width population leaves prefixBlocks block blockIn
    have message : result.2.revealed = prefixBlocks ++ [block] ++ path := by rw [shape]
    have messageWidth : CollisionByteMessages.UniformWidth 16 result.2.revealed := by
      rw [message]
      intro value valueIn
      simp only [List.mem_append, List.mem_singleton] at valueIn
      rcases valueIn with (before | rfl) | after
      · exact prefixWidth value before
      · exact blockWidth
      · exact width value after
    constructor
    · rw [CollisionByteMessages.flatten_length 16 _ messageWidth, length, Nat.mul_comm]
    · refine ⟨([block] ++ path).flatten, ?_⟩
      simp only [message, List.flatten_append, List.append_assoc]

noncomputable def herdingFailure (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (initial : Fin population) (depth : Nat) (leaves : List (Fin population)) (prefixBlocks : List Block) : Finset Universe :=
  wrongOrNone (fun sample => herdingRun population (compress sample) initial depth leaves prefixBlocks)
    (fun sample => HerdingCorrect population (compress sample) initial depth prefixBlocks)

theorem herding_failure_covered [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64) :
    herdingFailure population compress initial depth leaves prefixBlocks ⊆
      CollisionRequestDiamond.buildFailure population compress depth leaves ∪
      bridgeEvent population compress
        (fun sample => herdingContext population sourceSize (compress sample) initial depth leaves size prefixBlocks paddingFits) := by
  intro sample member
  have empty := (wrong_or_none_iff _ _
    (fun value result returned => herding_run_correct population (compress value) initial depth leaves prefixBlocks result returned) sample).mp member
  rcases (herding_no_result_iff population (compress sample) initial depth leaves prefixBlocks).mp empty with failed | failed
  · exact Finset.mem_union_left _ (by simpa [CollisionRequestDiamond.buildFailure, failed])
  · exact Finset.mem_union_right _ ((herding_bridge_event_iff population sourceSize compress initial depth leaves size prefixBlocks paddingFits sample).mpr failed)

set_option maxRecDepth 4096 in
theorem herding_failure_count [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (depthBound : depth ≤ 10) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (offlineModel : CollisionRequestDiamond.FreshModel population compress depth leaves)
    (onlineModel : BridgeFreshModel population compress
      (fun sample => herdingContext population sourceSize (compress sample) initial depth leaves size prefixBlocks paddingFits)) :
    (herdingFailure population compress initial depth leaves prefixBlocks).card * 2 ^ 128 ≤ Fintype.card Universe := by
  exact whole_count_bound _ _ _
    (herding_failure_covered population sourceSize compress initial depth leaves size prefixBlocks paddingFits)
    (CollisionRequestDiamond.build_failure_bound population sourceSize compress depth depthBound leaves size offlineModel)
    (bridge_model_bound population (by omega) compress _ onlineModel)

theorem herding_failure_probability [DecidableEq Universe] [Nonempty Universe]
    (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (initial : Fin population)
    (depth : Nat) (depthBound : depth ≤ 10) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (prefixBlocks : List Block) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (offlineModel : CollisionRequestDiamond.FreshModel population compress depth leaves)
    (onlineModel : BridgeFreshModel population compress
      (fun sample => herdingContext population sourceSize (compress sample) initial depth leaves size prefixBlocks paddingFits)) :
    ((herdingFailure population compress initial depth leaves prefixBlocks).card : Rat) /
      (Fintype.card Universe : Rat) ≤ 1 / (2 : Rat) ^ 128 :=
  count_probability _ (herding_failure_count population sourceSize compress initial depth depthBound leaves size
    prefixBlocks paddingFits offlineModel onlineModel)

def expandableCandidates (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) : List Block :=
  CollisionBridgeProbability.candidates population
    (CollisionBridgeProbability.occupied population compress levels initial (CollisionExpandablePublic.target levels))

def expandablePrepared (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (atLeastTwo : 2 ≤ levels) (initial : Fin population)
    (report : CollisionRetryExpandable.Expansion (Fin population)) : BridgeContext population where
  state := report.state
  targets := CollisionBridgeProbability.occupied population compress levels initial (CollisionExpandablePublic.target levels)
  positive := CollisionBridgeProbability.source_target_positive population compress levels atLeastTwo initial
  candidates := expandableCandidates population compress levels initial
  size := (CollisionBridgeProbability.candidates_properties population _).1

def expandableContext (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (atLeastTwo : 2 ≤ levels) (initial : Fin population) : Option (BridgeContext population) :=
  (CollisionRetryExpandable.build compress (CollisionRetryDiamond.scopedChoice population 23 compress 16 144)
    levels 0 0 initial).outcome.map (expandablePrepared population compress levels atLeastTwo initial)

theorem expandable_candidate_distinct (population : Nat) (sourceSize : population = 65536)
    (compress : Fin population → Block → Fin population) (levels : Nat) (atLeastTwo : 2 ≤ levels)
    (initial : Fin population) : (expandableCandidates population compress levels initial).Nodup := by
  unfold expandableCandidates CollisionBridgeProbability.candidates CollisionExpandableController.counters
  apply List.Nodup.map_on ?_ List.nodup_range
  intro left leftIn right rightIn same
  exact CollisionCounterEncoding.block_injective 112 left right
    (CollisionBridgeProbability.source_counter_field population sourceSize _
      (CollisionBridgeProbability.source_target_positive population compress levels atLeastTwo initial) left (List.mem_range.mp leftIn))
    (CollisionBridgeProbability.source_counter_field population sourceSize _
      (CollisionBridgeProbability.source_target_positive population compress levels atLeastTwo initial) right (List.mem_range.mp rightIn)) same

theorem expandable_bridge_domain_separation (population : Nat)
    (compress : Fin population → Block → Fin population) (levels : Nat) (initial : Fin population)
    (block : Block) (member : block ∈ expandableCandidates population compress levels initial)
    (other : Block) (domain : Byte) (header : other.head? = some domain)
    (prior : domain = 16 ∨ domain = 144 ∨ domain = 96 ∨ domain = 128 ∨
      ∃ level < 12, domain = BitVec.ofNat 8 (64 + level)) : block ≠ other := by
  have different : (112 : Byte) ≠ domain := by
    rcases prior with rfl | rfl | rfl | rfl | ⟨level, bounded, rfl⟩
    · decide
    · decide
    · decide
    · decide
    · intro equal
      have numeric := congrArg BitVec.toNat equal
      change 112 = (64 + level) % 256 at numeric
      rw [Nat.mod_eq_of_lt (by omega)] at numeric
      omega
  exact CollisionRequestProtocol.distinct_block_domains 112 domain different block other
    ((CollisionBridgeProbability.candidates_properties population _).2.2 block member) header

theorem expandable_bridge_event_iff (population : Nat)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat) (atLeastTwo : 2 ≤ levels)
    (initial : Fin population) (sample : Universe) :
    sample ∈ bridgeEvent population compress
      (fun value => expandableContext population (compress value) levels atLeastTwo initial) ↔
    ∃ report, (CollisionRetryExpandable.build (compress sample)
      (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 16 144) levels 0 0 initial).outcome = some report ∧
      (CollisionExpandableBridge.search (compress sample) Fin.val levels initial report.state
        (CollisionExpandablePublic.target levels) (expandableCandidates population (compress sample) levels initial)).hit = none := by
  rw [bridge_event_iff]
  cases built : (CollisionRetryExpandable.build (compress sample)
      (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 16 144) levels 0 0 initial).outcome with
  | none =>
      constructor
      · rintro ⟨value, reached, _⟩
        unfold expandableContext at reached
        rw [built] at reached
        cases reached
      · rintro ⟨report, returned, _⟩
        cases returned
  | some report =>
      simp only [expandableContext, built, Option.map_some, Option.some.injEq]
      constructor
      · rintro ⟨value, rfl, misses⟩
        exact ⟨report, rfl, (CollisionBridgeProbability.search_failure_iff_occupied population
          (compress sample) levels initial report.state _ _).mpr misses⟩
      · rintro ⟨other, rfl, failed⟩
        exact ⟨_, rfl, (CollisionBridgeProbability.search_failure_iff_occupied population
          (compress sample) levels initial report.state _ _).mp failed⟩

theorem except_output_iff {Failure Value : Type} (outcome : Except Failure Value) (result : Value) :
    outcome.toOption = some result ↔ outcome = .ok result := by
  cases outcome <;> simp [Except.toOption]

theorem except_none_iff {Failure Value : Type} (outcome : Except Failure Value) :
    outcome.toOption = none ↔ ¬ ∃ result, outcome = .ok result := by
  cases outcome <;> simp [Except.toOption]

def expandableRun (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) : Option (CollisionExpandablePublic.Result (Fin population)) :=
  (CollisionRetryExpandable.run compress (CollisionRetryDiamond.scopedChoice population 23 compress 16 144)
    Fin.val levels initial (expandableCandidates population compress levels initial)).toOption

theorem retry_expandable_original {State : Type} [DecidableEq State] (compress : State → Block → State)
    (choose : CollisionRetryDiamond.Choice State) (encode : State → Nat) (levels : Nat) (initial : State)
    (candidates : List Block) (result : CollisionExpandablePublic.Result State)
    (returned : CollisionRetryExpandable.run compress choose encode levels initial candidates = .ok result) :
    result.original = CollisionExpandablePublic.target levels := by
  cases built : (CollisionRetryExpandable.build compress choose levels 0 0 initial).outcome with
  | none => simp only [CollisionRetryExpandable.run, built] at returned; cases returned
  | some report =>
      cases found : (CollisionExpandableBridge.search compress encode levels initial report.state
          (CollisionExpandablePublic.target levels) candidates).hit with
      | none => simp only [CollisionRetryExpandable.run, built, found] at returned; cases returned
      | some pair =>
          have data := CollisionExpandablePublic.finish_facts compress initial (CollisionExpandablePublic.target levels)
            (CollisionRetryExpandable.stageReport report (CollisionRetryExpandable.build compress choose levels 0 0 initial).calls)
            pair.1 pair.2 _ result (by simpa only [CollisionRetryExpandable.run, built, found] using returned)
          rw [data.1]
          rfl

def ExpandableCorrect (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (result : CollisionExpandablePublic.Result (Fin population)) : Prop :=
  result.original = CollisionExpandablePublic.target levels ∧ CollisionExpandablePublic.Correct compress initial result

theorem expandable_run_correct (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (result : CollisionExpandablePublic.Result (Fin population))
    (returned : expandableRun population compress levels initial = some result) :
    ExpandableCorrect population compress levels initial result := by
  have actual := (except_output_iff _ result).mp returned
  exact ⟨retry_expandable_original compress _ Fin.val levels initial _ result actual,
    CollisionRetryExpandable.run_sound compress _ Fin.val levels initial _ result actual⟩

theorem expandable_no_result_iff (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) :
    expandableRun population compress levels initial = none ↔
      (CollisionRetryExpandable.build compress (CollisionRetryDiamond.scopedChoice population 23 compress 16 144)
        levels 0 0 initial).outcome = none ∨
      ∃ report, (CollisionRetryExpandable.build compress (CollisionRetryDiamond.scopedChoice population 23 compress 16 144)
        levels 0 0 initial).outcome = some report ∧
        (CollisionExpandableBridge.search compress Fin.val levels initial report.state (CollisionExpandablePublic.target levels)
          (expandableCandidates population compress levels initial)).hit = none := by
  rw [expandableRun, except_none_iff]
  exact CollisionRetryExpandable.whole_no_result_iff compress _
    (CollisionRetryDiamond.scoped_choice_sound population 23 compress 16 144) Fin.val Fin.val_injective levels initial _
    (CollisionBridgeProbability.candidates_properties population _).2.1
    (CollisionBridgeProbability.candidates_properties population _).2.2

noncomputable def expandableFailure (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) : Finset Universe :=
  wrongOrNone (fun sample => expandableRun population (compress sample) levels initial)
    (fun sample => ExpandableCorrect population (compress sample) levels initial)

theorem expandable_failure_covered [DecidableEq Universe] (population : Nat)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat) (atLeastTwo : 2 ≤ levels)
    (initial : Fin population) :
    expandableFailure population compress levels initial ⊆
      CollisionRequestExpandable.buildFailure population compress levels initial ∪
      bridgeEvent population compress (fun sample => expandableContext population (compress sample) levels atLeastTwo initial) := by
  intro sample member
  have empty := (wrong_or_none_iff _ _
    (fun value result returned => expandable_run_correct population (compress value) levels initial result returned) sample).mp member
  rcases (expandable_no_result_iff population (compress sample) levels initial).mp empty with failed | failed
  · exact Finset.mem_union_left _ (by simpa [CollisionRequestExpandable.buildFailure, failed])
  · exact Finset.mem_union_right _ ((expandable_bridge_event_iff population compress levels atLeastTwo initial sample).mpr failed)

set_option maxRecDepth 4096 in
theorem expandable_failure_count [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (levelsBound : levels ≤ 12) (initial : Fin population)
    (offlineModel : CollisionRequestExpandable.FreshModel population compress levels initial)
    (onlineModel : BridgeFreshModel population compress
      (fun sample => expandableContext population (compress sample) levels atLeastTwo initial)) :
    (expandableFailure population compress levels initial).card * 2 ^ 128 ≤ Fintype.card Universe := by
  exact whole_count_bound _ _ _ (expandable_failure_covered population compress levels atLeastTwo initial)
    (CollisionRequestExpandable.build_failure_bound population sourceSize compress levels levelsBound initial offlineModel)
    (bridge_model_bound population (by omega) compress _ onlineModel)

theorem expandable_failure_probability [DecidableEq Universe] [Nonempty Universe]
    (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat)
    (atLeastTwo : 2 ≤ levels) (levelsBound : levels ≤ 12) (initial : Fin population)
    (offlineModel : CollisionRequestExpandable.FreshModel population compress levels initial)
    (onlineModel : BridgeFreshModel population compress
      (fun sample => expandableContext population (compress sample) levels atLeastTwo initial)) :
    ((expandableFailure population compress levels initial).card : Rat) /
      (Fintype.card Universe : Rat) ≤ 1 / (2 : Rat) ^ 128 :=
  count_probability _ (expandable_failure_count population sourceSize compress levels atLeastTwo levelsBound initial offlineModel onlineModel)

end Cryptopals.CollisionReliabilityPublic
