import CollisionBridgeProbability

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionFreshAllocation

open CollisionJouxController

def indices (domain : Byte) (forbidden : Finset Block) (needed : Nat) : List Nat :=
  ((List.range (forbidden.card + needed)).filter (fun index =>
    decide (CollisionCounterEncoding.block domain index ∉ forbidden))).take needed

theorem indices_fresh (domain : Byte) (forbidden : Finset Block) (needed index : Nat)
    (member : index ∈ indices domain forbidden needed) : CollisionCounterEncoding.block domain index ∉ forbidden := by
  have filtered := List.mem_of_mem_take member
  simpa only [List.mem_filter, decide_eq_true_eq] using (List.mem_filter.mp filtered).2

theorem indices_bound (domain : Byte) (forbidden : Finset Block) (needed index : Nat)
    (member : index ∈ indices domain forbidden needed) : index < forbidden.card + needed := by
  exact List.mem_range.mp (List.mem_filter.mp (List.mem_of_mem_take member)).1

theorem indices_distinct (domain : Byte) (forbidden : Finset Block) (needed : Nat) :
    (indices domain forbidden needed).Nodup :=
  (List.nodup_range.filter _).take

theorem indices_count (domain : Byte) (forbidden : Finset Block) (needed : Nat)
    (fits : forbidden.card + needed ≤ 256 ^ 15) : (indices domain forbidden needed).length = needed := by
  let span := Finset.range (forbidden.card + needed)
  let bad := span.filter (fun index => CollisionCounterEncoding.block domain index ∈ forbidden)
  let good := span.filter (fun index => CollisionCounterEncoding.block domain index ∉ forbidden)
  have encodedUnique : Set.InjOn (CollisionCounterEncoding.block domain) (bad : Set Nat) := by
    intro left leftIn right rightIn same
    have leftBound : left < forbidden.card + needed := Finset.mem_range.mp (Finset.mem_filter.mp leftIn).1
    have rightBound : right < forbidden.card + needed := Finset.mem_range.mp (Finset.mem_filter.mp rightIn).1
    exact CollisionCounterEncoding.block_injective domain left right (leftBound.trans_le fits) (rightBound.trans_le fits) same
  have imageCount : (bad.image (CollisionCounterEncoding.block domain)).card = bad.card :=
    Finset.card_image_iff.mpr encodedUnique
  have imageSubset : bad.image (CollisionCounterEncoding.block domain) ⊆ forbidden := by
    intro block member
    obtain ⟨index, within, rfl⟩ := Finset.mem_image.mp member
    exact (Finset.mem_filter.mp within).2
  have badBound : bad.card ≤ forbidden.card := by
    rw [← imageCount]
    exact Finset.card_le_card imageSubset
  have union : good ∪ bad = span := by
    ext index
    simp only [good, bad, Finset.mem_union, Finset.mem_filter]
    tauto
  have separate : Disjoint good bad := by
    apply Finset.disjoint_left.mpr
    intro index goodIn badIn
    exact (Finset.mem_filter.mp goodIn).2 (Finset.mem_filter.mp badIn).2
  have partition := Finset.card_union_of_disjoint separate
  rw [union] at partition
  have spanCount : span.card = forbidden.card + needed := Finset.card_range _
  have goodBound : needed ≤ good.card := by omega
  let filtered := (List.range (forbidden.card + needed)).filter (fun index =>
    decide (CollisionCounterEncoding.block domain index ∉ forbidden))
  have unique : filtered.Nodup := List.nodup_range.filter _
  have same : filtered.toFinset = good := by
    ext index
    simp [filtered, good, span]
  have count : filtered.length = good.card := by rw [← same]; exact (List.toFinset_card_of_nodup unique).symm
  change (filtered.take needed).length = needed
  rw [List.length_take]
  exact Nat.min_eq_left (by omega)

def blocks (domain : Byte) (forbidden : Finset Block) (needed : Nat) : List Block :=
  (indices domain forbidden needed).map (CollisionCounterEncoding.block domain)

theorem blocks_count (domain : Byte) (forbidden : Finset Block) (needed : Nat)
    (fits : forbidden.card + needed ≤ 256 ^ 15) : (blocks domain forbidden needed).length = needed := by
  simpa only [blocks, List.length_map] using indices_count domain forbidden needed fits

theorem blocks_distinct (domain : Byte) (forbidden : Finset Block) (needed : Nat)
    (fits : forbidden.card + needed ≤ 256 ^ 15) : (blocks domain forbidden needed).Nodup := by
  apply FiniteCollisionSearch.map_nodup_of_injective _ _ (indices_distinct domain forbidden needed)
  intro left leftIn right rightIn same
  exact CollisionCounterEncoding.block_injective domain left right
    ((indices_bound domain forbidden needed left leftIn).trans_le fits)
    ((indices_bound domain forbidden needed right rightIn).trans_le fits) same

theorem blocks_fresh (domain : Byte) (forbidden : Finset Block) (needed : Nat) :
    ∀ block ∈ blocks domain forbidden needed, block ∉ forbidden := by
  intro block member
  obtain ⟨index, within, rfl⟩ := List.mem_map.mp member
  exact indices_fresh domain forbidden needed index within

theorem blocks_width_domain (domain : Byte) (forbidden : Finset Block) (needed : Nat) :
    CollisionByteMessages.UniformWidth 16 (blocks domain forbidden needed) ∧
      ∀ block ∈ blocks domain forbidden needed, block.head? = some domain := by
  constructor
  · intro block member
    obtain ⟨index, _, rfl⟩ := List.mem_map.mp member
    exact CollisionCounterEncoding.block_width _ _
  · intro block member
    obtain ⟨index, _, rfl⟩ := List.mem_map.mp member
    exact CollisionCounterEncoding.block_domain _ _

variable {State : Type}

def forbiddenBlocks (history : List (State × Block)) : Finset Block := (history.map Prod.snd).toFinset

theorem forbidden_count (history : List (State × Block)) : (forbiddenBlocks history).card ≤ history.length := by
  simpa only [forbiddenBlocks, List.length_map] using (history.map Prod.snd).toFinset_card_le

theorem query_fresh (domain : Byte) (history : List (State × Block)) (needed : Nat) (state : State) :
    ∀ block ∈ blocks domain (forbiddenBlocks history) needed, (state, block) ∉ history := by
  intro block member previous
  exact blocks_fresh domain (forbiddenBlocks history) needed block member
    (List.mem_toFinset.mpr (List.mem_map.mpr ⟨(state, block), previous, rfl⟩))

theorem prefix_count_from_padding (prefixLength depth : Nat)
    (fits : 128 * (prefixLength + 1 + depth) < (2 : Nat) ^ 64) : prefixLength < (2 : Nat) ^ 57 := by omega

theorem source_room_numeric :
    ((2 : Nat) ^ 57 - 1) + 1023 * (23 * (4 * 65536)) + 1 + 65536 * 138 ≤ (256 : Nat) ^ 15 := by decide +kernel

theorem source_field_room (history : List (State × Block)) (prefixLength needed : Nat)
    (prefixBound : prefixLength < (2 : Nat) ^ 57)
    (historyBound : history.length ≤ prefixLength + 1023 * (23 * (4 * 65536)) + 1)
    (neededBound : needed ≤ 65536 * 138) : (forbiddenBlocks history).card + needed ≤ (256 : Nat) ^ 15 := by
  have cardinal := forbidden_count history
  have room := source_room_numeric
  omega

/-- Manual membership with an explicit count of block-equality tests. -/
def memberWithWork (needle : Block) : List Block → Bool × Nat
  | [] => (false, 0)
  | block :: rest =>
      if block = needle then (true, 1)
      else let following := memberWithWork needle rest; (following.1, following.2 + 1)

theorem member_correct (needle : Block) (haystack : List Block) :
    (memberWithWork needle haystack).1 = true ↔ needle ∈ haystack := by
  induction haystack with
  | nil => simp [memberWithWork]
  | cons block rest ih =>
      by_cases same : block = needle
      · simp [memberWithWork, same]
      · simp [memberWithWork, same, Ne.symm same, ih]

theorem member_work (needle : Block) (haystack : List Block) :
    (memberWithWork needle haystack).2 ≤ haystack.length := by
  induction haystack with
  | nil => simp [memberWithWork]
  | cons block rest ih =>
      by_cases same : block = needle
      · simp [memberWithWork, same]
      · simpa [memberWithWork, same] using Nat.add_le_add_right ih 1

theorem member_boolean (needle : Block) (haystack : List Block) :
    (memberWithWork needle haystack).1 = decide (needle ∈ haystack) := by
  by_cases present : needle ∈ haystack
  · simpa only [decide_eq_true present] using (member_correct needle haystack).mpr present
  · have absent : (memberWithWork needle haystack).1 = false := by
      cases result : (memberWithWork needle haystack).1 with
      | false => rfl
      | true => exact False.elim (present ((member_correct needle haystack).mp result))
    simpa only [decide_eq_false present] using absent

def manualIndices (domain : Byte) (previous : List Block) (needed : Nat) : List Nat :=
  ((List.range (previous.length + needed)).filter (fun index =>
    !(memberWithWork (CollisionCounterEncoding.block domain index) previous).1)).take needed

theorem manual_indices_equivalent (domain : Byte) (previous : List Block) (needed : Nat) (unique : previous.Nodup) :
    manualIndices domain previous needed = indices domain previous.toFinset needed := by
  simp [manualIndices, indices, member_boolean, List.toFinset_card_of_nodup unique]

def preparationComparisons (domain : Byte) (previous : List Block) (needed : Nat) : Nat :=
  ∑ index ∈ Finset.range (previous.length + needed),
    (memberWithWork (CollisionCounterEncoding.block domain index) previous).2

theorem preparation_work (domain : Byte) (previous : List Block) (needed : Nat) :
    preparationComparisons domain previous needed ≤ (previous.length + needed) * previous.length := by
  unfold preparationComparisons
  calc
    _ ≤ ∑ _index ∈ Finset.range (previous.length + needed), previous.length := by
      apply Finset.sum_le_sum
      intro index _
      exact member_work (CollisionCounterEncoding.block domain index) previous
    _ = _ := by simp

def remember (block : Block) (previous : List Block) : List Block :=
  if (memberWithWork block previous).1 then previous else block :: previous

theorem remember_distinct (block : Block) (previous : List Block) (unique : previous.Nodup) :
    (remember block previous).Nodup := by
  by_cases present : block ∈ previous
  · have found := (member_correct block previous).mpr present
    simpa [remember, found] using unique
  · have absent : (memberWithWork block previous).1 = false := by simp [member_boolean, present]
    simpa [remember, absent] using List.nodup_cons.mpr ⟨present, unique⟩

theorem remember_membership (block item : Block) (previous : List Block) :
    item ∈ remember block previous ↔ item = block ∨ item ∈ previous := by
  by_cases present : block ∈ previous
  · have found := (member_correct block previous).mpr present
    simp only [remember, found, ↓reduceIte]
    constructor
    · exact Or.inr
    · rintro (rfl | earlier)
      · exact present
      · exact earlier
  · have absent : (memberWithWork block previous).1 = false := by simp [member_boolean, present]
    simp [remember, absent]

theorem remember_length (block : Block) (previous : List Block) : (remember block previous).length ≤ previous.length + 1 := by
  unfold remember
  split <;> simp

def rememberAll : List Block → List Block
  | [] => []
  | block :: rest => remember block (rememberAll rest)

theorem remember_all_distinct (history : List Block) : (rememberAll history).Nodup := by
  induction history with
  | nil => simp [rememberAll]
  | cons block rest ih => exact remember_distinct block (rememberAll rest) ih

theorem remember_all_membership (history : List Block) (item : Block) : item ∈ rememberAll history ↔ item ∈ history := by
  induction history with
  | nil => simp [rememberAll]
  | cons block rest ih => simp [rememberAll, remember_membership, ih]

theorem remember_all_length (history : List Block) : (rememberAll history).length ≤ history.length := by
  induction history with
  | nil => simp [rememberAll]
  | cons block rest ih =>
      have bound := remember_length block (rememberAll rest)
      simp only [rememberAll, List.length_cons]
      omega

def manualBlocks (domain : Byte) (history : List Block) (needed : Nat) : List Block :=
  (manualIndices domain (rememberAll history) needed).map (CollisionCounterEncoding.block domain)

theorem manual_blocks_equivalent (domain : Byte) (history : List Block) (needed : Nat) :
    manualBlocks domain history needed = blocks domain history.toFinset needed := by
  have same : (rememberAll history).toFinset = history.toFinset := by
    ext block
    simp only [List.mem_toFinset, remember_all_membership]
  simp only [manualBlocks, manual_indices_equivalent _ _ _ (remember_all_distinct history), same, blocks]

def rememberComparisons : List Block → Nat
  | [] => 0
  | block :: rest => rememberComparisons rest + (memberWithWork block (rememberAll rest)).2

theorem remember_work (history : List Block) : rememberComparisons history ≤ history.length * history.length := by
  induction history with
  | nil => simp [rememberComparisons]
  | cons block rest ih =>
      have work := member_work block (rememberAll rest)
      have size := remember_all_length rest
      simp only [rememberComparisons, List.length_cons, Nat.succ_mul, Nat.mul_succ]
      omega

theorem manual_blocks_guarantees (domain : Byte) (history : List Block) (needed : Nat)
    (fits : history.toFinset.card + needed ≤ 256 ^ 15) :
    (manualBlocks domain history needed).length = needed ∧ (manualBlocks domain history needed).Nodup ∧
      CollisionByteMessages.UniformWidth 16 (manualBlocks domain history needed) ∧
      (∀ block ∈ manualBlocks domain history needed, block.head? = some domain) ∧
      ∀ block ∈ manualBlocks domain history needed, block ∉ history := by
  rw [manual_blocks_equivalent]
  refine ⟨blocks_count domain history.toFinset needed fits, blocks_distinct domain history.toFinset needed fits,
    (blocks_width_domain domain history.toFinset needed).1, (blocks_width_domain domain history.toFinset needed).2, ?_⟩
  intro block member previous
  exact blocks_fresh domain history.toFinset needed block member (List.mem_toFinset.mpr previous)

theorem source_allocation (domain : Byte) (history : List (State × Block)) (prefixLength needed : Nat)
    (prefixBound : prefixLength < (2 : Nat) ^ 57)
    (historyBound : history.length ≤ prefixLength + 1023 * (23 * (4 * 65536)) + 1)
    (neededBound : needed ≤ 65536 * 138) :
    (manualBlocks domain (history.map Prod.snd) needed).length = needed ∧
      (manualBlocks domain (history.map Prod.snd) needed).Nodup ∧
      CollisionByteMessages.UniformWidth 16 (manualBlocks domain (history.map Prod.snd) needed) ∧
      (∀ block ∈ manualBlocks domain (history.map Prod.snd) needed, block.head? = some domain) ∧
      ∀ state block, block ∈ manualBlocks domain (history.map Prod.snd) needed → (state, block) ∉ history := by
  rw [manual_blocks_equivalent]
  have fits := source_field_room history prefixLength needed prefixBound historyBound neededBound
  refine ⟨blocks_count domain (forbiddenBlocks history) needed fits,
    blocks_distinct domain (forbiddenBlocks history) needed fits,
    (blocks_width_domain domain (forbiddenBlocks history) needed).1,
    (blocks_width_domain domain (forbiddenBlocks history) needed).2, ?_⟩
  intro state block member
  exact query_fresh domain history needed state block member

end Cryptopals.CollisionFreshAllocation
