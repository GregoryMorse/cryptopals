import Solution1_6

set_option autoImplicit false

/-! Cached exact distance statistics and a manual stable size ranking.
Only complete blocks enter the estimate. Search limits are public inputs;
the familiar 40/8/8 configuration is an explicit instance, not an answer. -/
namespace Cryptopals.RepeatingXorSizes

open FixedXor BreakRepeatingXor

structure Settings where
  maximumSize : Nat
  sampledBlocks : Nat
  retainedSizes : Nat

def standard : Settings := ⟨40, 8, 8⟩

def firstBlocks (settings : Settings) (data : List Byte) (size : Nat) : List (List Byte) :=
  (List.range (min settings.sampledBlocks (data.length / size))).map
    (fun index => (data.drop (index * size)).take size)

theorem first_blocks_count (settings : Settings) (data : List Byte) (size : Nat) :
    (firstBlocks settings data size).length = min settings.sampledBlocks (data.length / size) := by
  simp only [firstBlocks, List.length_map, List.length_range]

theorem first_blocks_complete (settings : Settings) (data : List Byte) (size : Nat) (positive : 0 < size)
    (block : List Byte) (member : block ∈ firstBlocks settings data size) : block.length = size := by
  obtain ⟨index, inside, equal⟩ := List.mem_map.mp member
  have range := List.mem_range.mp inside
  have below : index < data.length / size := Nat.lt_of_lt_of_le range (Nat.min_le_right _ _)
  have enough : (index + 1) * size ≤ data.length := (Nat.le_div_iff_mul_le positive).1 (Nat.succ_le_of_lt below)
  have expanded : index * size + size ≤ data.length := by simpa only [Nat.add_mul, Nat.one_mul] using enough
  have remaining : size ≤ data.length - index * size := by omega
  rw [← equal]
  simp only [List.length_take, List.length_drop, Nat.min_eq_left remaining]

def pairCount : Nat → Nat
  | 0 => 0
  | count + 1 => count + pairCount count

theorem pair_distances_count (blocks : List (List Byte)) : (pairDistances blocks).length = pairCount blocks.length := by
  induction blocks with
  | nil => rfl
  | cons block rest ih => simp only [pairDistances, List.length_append, List.length_map, ih, List.length_cons, pairCount]

theorem pair_count_monotone (a b : Nat) (bounded : a ≤ b) : pairCount a ≤ pairCount b := by
  induction b generalizing a with
  | zero =>
      have zero : a = 0 := by omega
      subst a
      exact Nat.le_refl _
  | succ b ih =>
      cases a with
      | zero => exact Nat.zero_le _
      | succ a => exact Nat.add_le_add (by omega) (ih a (by omega))

theorem standard_pair_count_bound (data : List Byte) (size : Nat) :
    (pairDistances (firstBlocks standard data size)).length ≤ 28 := by
  rw [pair_distances_count]
  have count : (firstBlocks standard data size).length ≤ 8 := by
    rw [first_blocks_count]
    exact Nat.min_le_left _ _
  exact Nat.le_trans (pair_count_monotone _ 8 count) (by decide)

def eligibleSizes (settings : Settings) (data : List Byte) : List Nat :=
  ((List.range (settings.maximumSize - 1)).map (fun index => index + 2)).filter
    (fun size => decide (2 ≤ (firstBlocks settings data size).length))

structure SizeScore where
  size : Nat
  meanDistance : Rat
  deriving DecidableEq

def statistics (settings : Settings) (data : List Byte) : List SizeScore :=
  (eligibleSizes settings data).map (fun size =>
    ⟨size, normalizedDistance size (firstBlocks settings data size)⟩)

theorem eligible_sizes_nodup (settings : Settings) (data : List Byte) : (eligibleSizes settings data).Nodup := by
  unfold eligibleSizes
  have original : List.Pairwise (fun a b : Nat => a ≠ b) (List.range (settings.maximumSize - 1)) := List.nodup_range
  have shifted := List.Pairwise.map (R := fun a b : Nat => a ≠ b) (S := fun a b : Nat => a ≠ b)
    (fun index => index + 2) (fun a b different equal => different (by omega)) original
  exact List.Pairwise.filter _ shifted

def Precedes (a b : SizeScore) : Prop :=
  a.meanDistance < b.meanDistance ∨ a.meanDistance = b.meanDistance ∧ a.size ≤ b.size

instance (a b : SizeScore) : Decidable (Precedes a b) := by unfold Precedes; infer_instance

theorem precedes_total (a b : SizeScore) : Precedes a b ∨ Precedes b a := by
  by_cases less : a.meanDistance < b.meanDistance
  · exact Or.inl (Or.inl less)
  · by_cases greater : b.meanDistance < a.meanDistance
    · exact Or.inr (Or.inl greater)
    · have same := Rat.le_antisymm (Rat.not_lt.mp greater) (Rat.not_lt.mp less)
      rcases Nat.le_total a.size b.size with smaller | larger
      · exact Or.inl (Or.inr ⟨same, smaller⟩)
      · exact Or.inr (Or.inr ⟨same.symm, larger⟩)

theorem precedes_trans (a b c : SizeScore) (ab : Precedes a b) (bc : Precedes b c) : Precedes a c := by
  rcases ab with lower | ⟨equal, sizeBound⟩
  · rcases bc with lowerNext | ⟨equalNext, _⟩
    · apply Or.inl
      apply Rat.lt_of_le_of_ne (Rat.le_trans (Rat.le_of_lt lower) (Rat.le_of_lt lowerNext))
      intro same
      have backwards : c.meanDistance ≤ b.meanDistance := by
        rw [← same]
        exact Rat.le_of_lt lower
      exact (Rat.not_lt.mpr backwards) lowerNext
    · exact Or.inl (equalNext ▸ lower)
  · rcases bc with lowerNext | ⟨equalNext, sizeBoundNext⟩
    · exact Or.inl (equal ▸ lowerNext)
    · exact Or.inr ⟨equal.trans equalNext, Nat.le_trans sizeBound sizeBoundNext⟩

def insert (value : SizeScore) : List SizeScore → List SizeScore
  | [] => [value]
  | first :: rest => if Precedes value first then value :: first :: rest else first :: insert value rest

def rank : List SizeScore → List SizeScore
  | [] => []
  | first :: rest => insert first (rank rest)

theorem insert_membership (entry value : SizeScore) (entries : List SizeScore) :
    entry ∈ insert value entries ↔ entry = value ∨ entry ∈ entries := by
  induction entries with
  | nil => simp [insert]
  | cons first rest ih =>
      by_cases before : Precedes value first
      · simp only [insert, before, ↓reduceIte, List.mem_cons]
      · simp only [insert, before, ↓reduceIte, List.mem_cons, ih]
        exact or_left_comm

theorem insert_permutation (value : SizeScore) (entries : List SizeScore) :
    List.Perm (insert value entries) (value :: entries) := by
  induction entries with
  | nil => exact List.Perm.refl _
  | cons first rest ih =>
      by_cases before : Precedes value first
      · simp only [insert, before, ↓reduceIte]; exact List.Perm.refl _
      · simp only [insert, before, ↓reduceIte]
        exact (List.Perm.cons first ih).trans (List.Perm.swap _ _ _)

theorem insert_ordered (value : SizeScore) (entries : List SizeScore) (ordered : List.Pairwise Precedes entries) :
    List.Pairwise Precedes (insert value entries) := by
  induction entries with
  | nil => simp [insert]
  | cons first rest ih =>
      obtain ⟨head, tail⟩ := List.pairwise_cons.mp ordered
      by_cases before : Precedes value first
      · simp only [insert, before, ↓reduceIte, List.pairwise_cons]
        refine ⟨?_, head, tail⟩
        intro entry member
        rcases List.mem_cons.mp member with same | later
        · simpa only [same] using before
        · exact precedes_trans value first entry before (head entry later)
      · simp only [insert, before, ↓reduceIte, List.pairwise_cons]
        refine ⟨?_, ih tail⟩
        intro entry member
        rcases (insert_membership entry value rest).1 member with same | later
        · subst entry
          exact (precedes_total value first).resolve_left before
        · exact head entry later

theorem rank_permutation (entries : List SizeScore) : List.Perm (rank entries) entries := by
  induction entries with
  | nil => exact List.Perm.refl _
  | cons first rest ih => exact (insert_permutation first (rank rest)).trans (List.Perm.cons first ih)

theorem rank_ordered (entries : List SizeScore) : List.Pairwise Precedes (rank entries) := by
  induction entries with
  | nil => trivial
  | cons first rest ih => exact insert_ordered first (rank rest) ih

def retained (settings : Settings) (data : List Byte) : List SizeScore :=
  (rank (statistics settings data)).take settings.retainedSizes

theorem statistics_count (settings : Settings) (data : List Byte) :
    (statistics settings data).length ≤ settings.maximumSize - 1 := by
  simpa only [statistics, eligibleSizes, List.length_map, List.length_range] using
    List.length_filter_le (fun size => decide (2 ≤ (firstBlocks settings data size).length))
      ((List.range (settings.maximumSize - 1)).map (fun index => index + 2))

theorem retained_count (settings : Settings) (data : List Byte) :
    (retained settings data).length ≤ settings.retainedSizes := by
  unfold retained
  rw [List.length_take]
  exact Nat.min_le_left _ _

theorem retained_is_statistic (settings : Settings) (data : List Byte) (entry : SizeScore)
    (member : entry ∈ retained settings data) : entry ∈ statistics settings data := by
  exact (rank_permutation _).mem_iff.mp (List.mem_of_mem_take member)

theorem retained_sizes_nodup (settings : Settings) (data : List Byte) :
    ((retained settings data).map SizeScore.size).Nodup := by
  have source : ((statistics settings data).map SizeScore.size).Nodup := by
    simpa only [statistics, List.map_map, Function.comp_def, List.map_id'] using eligible_sizes_nodup settings data
  have ranked : ((rank (statistics settings data)).map SizeScore.size).Nodup :=
    ((rank_permutation _).map SizeScore.size).nodup_iff.mpr source
  unfold retained
  rw [List.map_take]
  apply List.nodup_iff_pairwise_ne.mpr
  exact List.Pairwise.take (i := settings.retainedSizes) (List.nodup_iff_pairwise_ne.mp ranked)

theorem statistic_domain (settings : Settings) (data : List Byte) (entry : SizeScore)
    (member : entry ∈ statistics settings data) :
    2 ≤ entry.size ∧ entry.size ≤ settings.maximumSize ∧
      2 ≤ (firstBlocks settings data entry.size).length ∧
      entry.meanDistance = normalizedDistance entry.size (firstBlocks settings data entry.size) := by
  obtain ⟨size, eligible, equal⟩ := List.mem_map.mp member
  obtain ⟨generated, complete⟩ := List.mem_filter.mp eligible
  obtain ⟨index, within, sizeEq⟩ := List.mem_map.mp generated
  have bound := List.mem_range.mp within
  have enough : 2 ≤ (firstBlocks settings data size).length := of_decide_eq_true complete
  rw [← equal]
  refine ⟨?_, ?_, enough, rfl⟩ <;> simp only <;> omega

theorem retained_domain (settings : Settings) (data : List Byte) (entry : SizeScore)
    (member : entry ∈ retained settings data) :
    2 ≤ entry.size ∧ entry.size ≤ settings.maximumSize ∧
      2 ≤ (firstBlocks settings data entry.size).length ∧
      entry.meanDistance = normalizedDistance entry.size (firstBlocks settings data entry.size) :=
  statistic_domain settings data entry (retained_is_statistic settings data entry member)

theorem ranking_keeps_smallest (settings : Settings) (data : List Byte)
    (kept dropped : SizeScore) (keptMember : kept ∈ retained settings data)
    (droppedMember : dropped ∈ (rank (statistics settings data)).drop settings.retainedSizes) : Precedes kept dropped := by
  have ordered := rank_ordered (statistics settings data)
  rw [← List.take_append_drop settings.retainedSizes (rank (statistics settings data)), List.pairwise_append] at ordered
  exact ordered.2.2 kept keptMember dropped droppedMember

theorem standard_size_counts (data : List Byte) :
    (statistics standard data).length ≤ 39 ∧ (retained standard data).length ≤ 8 :=
  ⟨statistics_count standard data, retained_count standard data⟩

end Cryptopals.RepeatingXorSizes
