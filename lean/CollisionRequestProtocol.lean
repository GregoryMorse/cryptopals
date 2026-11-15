import CollisionFreshAllocation
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionRequestProtocol

open CollisionJouxController

variable {State : Type}

/-- The exact query history of ordinary left-to-right prefix hashing. -/
def prefixQueries (compress : State → Block → State) : State → List Block → List (State × Block)
  | _, [] => []
  | state, block :: rest => (state, block) :: prefixQueries compress (compress state block) rest

theorem prefix_query_count (compress : State → Block → State) (initial : State) (blocks : List Block) :
    (prefixQueries compress initial blocks).length = blocks.length := by
  induction blocks generalizing initial with
  | nil => rfl
  | cons block rest ih => simp only [prefixQueries, List.length_cons, ih]

theorem prefix_query_blocks (compress : State → Block → State) (initial : State) (blocks : List Block) :
    (prefixQueries compress initial blocks).map Prod.snd = blocks := by
  induction blocks generalizing initial with
  | nil => rfl
  | cons block rest ih => simp only [prefixQueries, List.map_cons, ih]

theorem prefix_query_membership (compress : State → Block → State) (initial state : State)
    (blocks : List Block) (block : Block) (member : (state, block) ∈ prefixQueries compress initial blocks) : block ∈ blocks := by
  rw [← prefix_query_blocks compress initial blocks]
  exact List.mem_map.mpr ⟨(state, block), member, rfl⟩

theorem prefix_allocation (compress : State → Block → State) (initial : State) (prefixBlocks : List Block)
    (depth needed : Nat) (paddingFits : 128 * (prefixBlocks.length + 1 + depth) < (2 : Nat) ^ 64)
    (neededBound : needed ≤ 65536 * 138) :
    (CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed).length = needed ∧
      (CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed).Nodup ∧
      CollisionByteMessages.UniformWidth 16 (CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed) ∧
      (∀ block ∈ CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed, block.head? = some (80 : Byte)) ∧
      ∀ state block, block ∈ CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed →
        (state, block) ∉ prefixQueries compress initial prefixBlocks := by
  have source := CollisionFreshAllocation.source_allocation (80 : Byte) (prefixQueries compress initial prefixBlocks)
    prefixBlocks.length needed (CollisionFreshAllocation.prefix_count_from_padding _ _ paddingFits)
    (by rw [prefix_query_count]; omega) neededBound
  simpa only [prefix_query_blocks] using source

theorem distinct_block_domains (left right : Byte) (different : left ≠ right) (first second : Block)
    (firstDomain : first.head? = some left) (secondDomain : second.head? = some right) : first ≠ second := by
  intro same
  exact different (Option.some.inj (firstDomain.symm.trans (same ▸ secondDomain)))

theorem padding_domain (count : Nat) (block : Block) (member : block ∈ CollisionCascadePublic.padding count) :
    block.head? = some (128 : Byte) := by
  simp only [CollisionCascadePublic.padding, List.mem_singleton] at member
  subst block
  rfl

theorem bridge_not_padding (prefixBlocks : List Block) (needed count : Nat) (block paddingBlock : Block)
    (fresh : block ∈ CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed)
    (padding : paddingBlock ∈ CollisionCascadePublic.padding count) : block ≠ paddingBlock :=
  distinct_block_domains 80 128 (by decide) block paddingBlock
    ((CollisionFreshAllocation.blocks_width_domain 80 prefixBlocks.toFinset needed).2 block
      (by simpa only [CollisionFreshAllocation.manual_blocks_equivalent] using fresh))
    (padding_domain count paddingBlock padding)

theorem bridge_not_offline_counter (prefixBlocks : List Block) (needed counter : Nat) (block : Block)
    (fresh : block ∈ CollisionFreshAllocation.manualBlocks 80 prefixBlocks needed)
    (domain : Byte) (offline : domain = 32 ∨ domain = 160) : block ≠ CollisionCounterEncoding.block domain counter := by
  have different : (80 : Byte) ≠ domain := by rcases offline with rfl | rfl <;> decide
  exact distinct_block_domains 80 domain different block (CollisionCounterEncoding.block domain counter)
    ((CollisionFreshAllocation.blocks_width_domain 80 prefixBlocks.toFinset needed).2 block
      (by simpa only [CollisionFreshAllocation.manual_blocks_equivalent] using fresh))
    (CollisionCounterEncoding.block_domain domain counter)

/-- Source compression values can be observed only through these two
counter-domain arrays during a retry-enabled offline diamond build. -/
theorem counter_draw_extensional (population retries task attempt : Nat)
    (first second : Fin population → Block → Fin population)
    (same : ∀ state block, block.head? = some (32 : Byte) ∨ block.head? = some (160 : Byte) →
      first state block = second state block) (left right : Fin population) :
    CollisionReliabilityController.counterDraw population retries task attempt first left right 32 160 =
      CollisionReliabilityController.counterDraw population retries task attempt second left right 32 160 := by
  apply Prod.ext
  · funext index
    exact same left _ (Or.inl (CollisionCounterEncoding.block_domain _ _))
  · funext index
    exact same right _ (Or.inr (CollisionCounterEncoding.block_domain _ _))

theorem scoped_run_extensional (population retries task : Nat) (first second : Fin population → Block → Fin population)
    (same : ∀ state block, block.head? = some (32 : Byte) ∨ block.head? = some (160 : Byte) →
      first state block = second state block) (left right : Fin population) (forbidden : Finset (Fin population)) :
    CollisionReliabilityController.scopedRun population retries task first left right 32 160 forbidden =
      CollisionReliabilityController.scopedRun population retries task second left right 32 160 forbidden := by
  funext attempt
  simp only [CollisionReliabilityController.scopedRun,
    counter_draw_extensional population retries task attempt first second same left right]

theorem scoped_choice_extensional (population retries : Nat) (first second : Fin population → Block → Fin population)
    (same : ∀ state block, block.head? = some (32 : Byte) ∨ block.head? = some (160 : Byte) →
      first state block = second state block) :
    CollisionRetryDiamond.scopedChoice population retries first 32 160 =
      CollisionRetryDiamond.scopedChoice population retries second 32 160 := by
  funext task seen left right
  simp only [CollisionRetryDiamond.scopedChoice,
    scoped_run_extensional population retries task first second same left right seen.toFinset]

theorem offline_build_extensional (population retries depth : Nat) (first second : Fin population → Block → Fin population)
    (same : ∀ state block, block.head? = some (32 : Byte) ∨ block.head? = some (160 : Byte) →
      first state block = second state block) (leaves : List (Fin population)) :
    CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population retries first 32 160) depth leaves 0 =
      CollisionRetryDiamond.build (CollisionRetryDiamond.scopedChoice population retries second 32 160) depth leaves 0 := by
  rw [scoped_choice_extensional population retries first second same]

section Counting

variable {Universe Context : Type} [Fintype Universe] [DecidableEq Context]

def reachedContexts (context : Universe → Option Context) : Finset Context :=
  Finset.univ.biUnion (fun sample => (context sample).toFinset)

theorem reached_context (context : Universe → Option Context) (sample : Universe) (value : Context)
    (reached : context sample = some value) : value ∈ reachedContexts context := by
  exact Finset.mem_biUnion.mpr ⟨sample, Finset.mem_univ _, by simp [reached]⟩

def contextFiber (context : Universe → Option Context) (value : Context) : Finset Universe :=
  Finset.univ.filter (fun sample => context sample = some value)

def fiberEvent (context : Universe → Option Context) (Tape : Context → Type)
    (observe : ∀ value, Universe → Tape value) (bad : ∀ value, Tape value → Bool) (value : Context) : Finset Universe :=
  Finset.univ.filter (fun sample => context sample = some value ∧ bad value (observe value sample) = true)

def requestEvent (context : Universe → Option Context) (Tape : Context → Type)
    (observe : ∀ value, Universe → Tape value) (bad : ∀ value, Tape value → Bool) : Finset Universe :=
  Finset.univ.filter (fun sample => (match context sample with
    | none => (false : Bool) | some value => bad value (observe value sample)) = true)

/-- The law describes fresh uniform coordinates by a bijection of each
reached-context fiber. No numerical failure bound is part of this law. -/
noncomputable def fiberEventEquiv (context : Universe → Option Context) (Tape Rest : Context → Type)
    (observe : ∀ value, Universe → Tape value) (bad : ∀ value, Tape value → Bool)
    (law : ∀ value, {sample : Universe // context sample = some value} ≃ (Tape value × Rest value))
    (coordinates : ∀ value sample, (law value sample).1 = observe value sample.val) (value : Context) :
    {sample : Universe // context sample = some value ∧ bad value (observe value sample) = true} ≃
      {tape : Tape value // bad value tape = true} × Rest value := {
  toFun := fun sample => (⟨(law value ⟨sample.val, sample.property.1⟩).1, by
      rw [coordinates]
      exact sample.property.2⟩, (law value ⟨sample.val, sample.property.1⟩).2)
  invFun := fun parts =>
    let original := (law value).symm (parts.1.val, parts.2)
    ⟨original.val, original.property, by
      have same : observe value original.val = parts.1.val :=
        (coordinates value original).symm.trans (congrArg Prod.fst ((law value).apply_symm_apply (parts.1.val, parts.2)))
      rw [same]
      exact parts.1.property⟩
  left_inv := by
    intro sample
    apply Subtype.ext
    exact congrArg (fun sample : {sample : Universe // context sample = some value} => sample.val)
      ((law value).symm_apply_apply ⟨sample.val, sample.property.1⟩)
  right_inv := by
    intro parts
    apply Prod.ext
    · apply Subtype.ext
      exact congrArg (fun pair : Tape value × Rest value => pair.1) ((law value).apply_symm_apply (parts.1.val, parts.2))
    · exact congrArg (fun pair : Tape value × Rest value => pair.2) ((law value).apply_symm_apply (parts.1.val, parts.2)) }

theorem fiber_event_bound (context : Universe → Option Context) (Tape Rest : Context → Type)
    [∀ value, Fintype (Tape value)] [∀ value, Fintype (Rest value)]
    (observe : ∀ value, Universe → Tape value) (bad : ∀ value, Tape value → Bool)
    (law : ∀ value, {sample : Universe // context sample = some value} ≃ (Tape value × Rest value))
    (coordinates : ∀ value sample, (law value sample).1 = observe value sample.val)
    (value : Context) (scale : Nat)
    (localBound : Fintype.card {tape : Tape value // bad value tape = true} * scale ≤ Fintype.card (Tape value)) :
    (fiberEvent context Tape observe bad value).card * scale ≤ (contextFiber context value).card := by
  classical
  have eventCount : (fiberEvent context Tape observe bad value).card =
      Fintype.card {tape : Tape value // bad value tape = true} * Fintype.card (Rest value) := by
    simpa only [fiberEvent, Fintype.card_subtype, Fintype.card_prod] using
      Fintype.card_congr (fiberEventEquiv context Tape Rest observe bad law coordinates value)
  have fullCount : (contextFiber context value).card = Fintype.card (Tape value) * Fintype.card (Rest value) := by
    simpa only [contextFiber, Fintype.card_subtype, Fintype.card_prod] using Fintype.card_congr (law value)
  rw [eventCount, fullCount]
  calc
    _ = (Fintype.card {tape : Tape value // bad value tape = true} * scale) * Fintype.card (Rest value) := by ac_rfl
    _ ≤ _ := Nat.mul_le_mul_right _ localBound

theorem context_fibers_fit (context : Universe → Option Context) (values : Finset Context) :
    (∑ value ∈ values, (contextFiber context value).card) ≤ Fintype.card Universe := by
  classical
  have injective : Set.InjOn (some : Context → Option Context) (values : Set Context) :=
    fun _ _ _ _ same => Option.some.inj same
  have partition := Finset.sum_card_fiberwise_eq_card_filter (Finset.univ : Finset Universe)
    (values.image some) context
  rw [Finset.sum_image injective] at partition
  calc
    _ = ((Finset.univ : Finset Universe).filter (fun sample => context sample ∈ values.image some)).card := partition
    _ ≤ _ := by
      simpa only [Finset.card_univ] using (Finset.card_filter_le (Finset.univ : Finset Universe)
        (fun sample => context sample ∈ values.image some))

/-- Conditional uniformity is enough even when all requests share the same
global random oracle and their failure events are correlated. -/
theorem request_event_bound (context : Universe → Option Context) (Tape Rest : Context → Type)
    [∀ value, Fintype (Tape value)] [∀ value, Fintype (Rest value)]
    (observe : ∀ value, Universe → Tape value) (bad : ∀ value, Tape value → Bool)
    (law : ∀ value, {sample : Universe // context sample = some value} ≃ (Tape value × Rest value))
    (coordinates : ∀ value sample, (law value sample).1 = observe value sample.val) (scale : Nat)
    (localBound : ∀ value ∈ reachedContexts context,
      Fintype.card {tape : Tape value // bad value tape = true} * scale ≤ Fintype.card (Tape value)) :
    (requestEvent context Tape observe bad).card * scale ≤ Fintype.card Universe := by
  classical
  have covered : requestEvent context Tape observe bad ⊆
      (reachedContexts context).biUnion (fiberEvent context Tape observe bad) := by
    intro sample member
    cases reached : context sample with
    | none => simp [requestEvent, reached] at member
    | some value =>
        have failure : bad value (observe value sample) = true := by simpa [requestEvent, reached] using member
        exact Finset.mem_biUnion.mpr ⟨value, reached_context context sample value reached,
          Finset.mem_filter.mpr ⟨Finset.mem_univ _, reached, failure⟩⟩
  calc
    _ ≤ ((reachedContexts context).biUnion (fiberEvent context Tape observe bad)).card * scale :=
      Nat.mul_le_mul_right _ (Finset.card_le_card covered)
    _ ≤ (∑ value ∈ reachedContexts context, (fiberEvent context Tape observe bad value).card) * scale :=
      Nat.mul_le_mul_right _ Finset.card_biUnion_le
    _ = ∑ value ∈ reachedContexts context, (fiberEvent context Tape observe bad value).card * scale := Finset.sum_mul _ _ _
    _ ≤ ∑ value ∈ reachedContexts context, (contextFiber context value).card := by
      apply Finset.sum_le_sum
      intro value member
      exact fiber_event_bound context Tape Rest observe bad law coordinates value scale (localBound value member)
    _ ≤ _ := context_fibers_fit context _

end Counting

end Cryptopals.CollisionRequestProtocol
