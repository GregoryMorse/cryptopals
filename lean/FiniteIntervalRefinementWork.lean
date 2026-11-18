import FiniteIntervalRank
import Mathlib.Algebra.Order.BigOperators.Group.Finset

set_option autoImplicit false

/-! Storage and comparison bounds for repeated intersections of finite
integer interval lists. The bounds use the initial point and run counts. -/
namespace Cryptopals.FiniteIntervalRefinementWork

open FiniteIntervalIntersection FiniteIntervalRank
open scoped BigOperators

abbrev starts := FiniteRunBounds.starts

/-- Every newly exposed run start has a distinct immediate predecessor
which was present in the larger set and has been deleted. -/
theorem new_starts_le_deleted (before after : Finset Nat) (nested : after ⊆ before) :
    ((starts after) \ (starts before)).card ≤ (before \ after).card := by
  apply Finset.card_le_card_of_injOn (fun point => point - 1)
  · intro point member
    obtain ⟨afterStart, notBeforeStart⟩ := Finset.mem_sdiff.mp member
    obtain ⟨inAfter, boundary⟩ := Finset.mem_filter.mp afterStart
    have inBefore := nested inAfter
    have notZero : point ≠ 0 := by
      intro zero
      exact notBeforeStart (Finset.mem_filter.mpr ⟨inBefore, Or.inl zero⟩)
    have predecessorIn : point - 1 ∈ before := by
      by_contra missing
      exact notBeforeStart (Finset.mem_filter.mpr ⟨inBefore, Or.inr missing⟩)
    exact Finset.mem_sdiff.mpr ⟨predecessorIn, boundary.resolve_left notZero⟩
  · intro a ha b hb equal
    have nonzero {point : Nat} (h : point ∈ starts after \ starts before) : point ≠ 0 := by
      intro zero
      obtain ⟨inAfter, notBefore⟩ := Finset.mem_sdiff.mp h
      exact notBefore (Finset.mem_filter.mpr ⟨nested (Finset.mem_filter.mp inAfter).1, Or.inl zero⟩)
    have aNonzero := nonzero ha
    have bNonzero := nonzero hb
    change a - 1 = b - 1 at equal
    omega

theorem relative_run_bound (before after : Finset Nat) (nested : after ⊆ before) :
    (starts after).card ≤ min after.card ((starts before).card + (before \ after).card) := by
  refine le_min (Finset.card_filter_le _ _) ?_
  have charge := new_starts_le_deleted before after nested
  have splitCard := Finset.card_sdiff_add_card_inter (starts after) (starts before)
  have common : (starts after ∩ starts before).card ≤ (starts before).card :=
    Finset.card_le_card Finset.inter_subset_right
  omega

theorem relative_storage_bound (before after : Finset Nat) (nested : after ⊆ before) :
    (starts after).card ≤ (before.card + (starts before).card) / 2 := by
  have left := (relative_run_bound before after nested).trans (min_le_left _ _)
  have right := (relative_run_bound before after nested).trans (min_le_right _ _)
  rw [Finset.card_sdiff_of_subset nested] at right
  have smaller := Finset.card_le_card nested
  omega

private theorem separated (intervals : List Interval) (ordered : intervals.Pairwise Before) :
    FiniteRunBounds.Separated intervals.toFinset := by
  induction intervals with
  | nil => simp [FiniteRunBounds.Separated]
  | cons head tail ih =>
    obtain ⟨gap, rest⟩ := List.pairwise_cons.mp ordered
    intro a ha b hb distinct
    simp only [List.mem_toFinset, List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · exact (distinct rfl).elim
    · exact Or.inl (gap b hb)
    · exact Or.inr (gap a ha)
    · exact ih rest a (List.mem_toFinset.mpr ha) b (List.mem_toFinset.mpr hb) distinct

theorem normalized_run_count (intervals : List Interval) (normal : Normalized intervals) :
    (starts (points intervals)).card = intervals.length := by
  have distinct : intervals.Nodup := by
    induction intervals with
    | nil => exact List.nodup_nil
    | cons head tail ih =>
      obtain ⟨before, tailOrdered⟩ := List.pairwise_cons.mp normal.ordered
      have tailNorm : Normalized tail :=
        ⟨fun a member => normal.valid a (List.mem_cons_of_mem _ member), tailOrdered⟩
      refine List.nodup_cons.mpr ⟨fun repeated => ?_, ih tailNorm⟩
      have valid := normal.valid head List.mem_cons_self
      have gap := before head repeated
      unfold Before at gap
      omega
  rw [FiniteRunBounds.starts_covered_card intervals.toFinset
    (fun a member => normal.valid a (List.mem_toFinset.mp member))
    (separated intervals normal.ordered), List.toFinset_card_of_nodup distinct]

def storage (initial : List Interval) : Nat :=
  (pointCount initial + initial.length) / 2

theorem interval_storage_bound (initial current : List Interval)
    (initialNorm : Normalized initial) (currentNorm : Normalized current)
    (nested : points current ⊆ points initial) :
    current.length ≤ storage initial := by
  have bound := relative_storage_bound (points initial) (points current) nested
  rw [normalized_run_count current currentNorm, normalized_run_count initial initialNorm,
    ← point_count_eq_card initial initialNorm.ordered] at bound
  exact bound

private theorem starts_interval (a : Interval) (valid : a.1 ≤ a.2) :
    starts (Finset.Icc a.1 a.2) = {a.1} := by
  ext point
  simp only [FiniteRunBounds.starts, Finset.mem_filter, Finset.mem_Icc, Finset.mem_singleton]
  constructor
  · rintro ⟨⟨lower, upper⟩, zero | missing⟩ <;> omega
  · rintro rfl
    refine ⟨⟨le_rfl, valid⟩, ?_⟩
    by_cases zero : a.1 = 0
    · exact Or.inl zero
    · exact Or.inr (by omega)

private def runCapacity (a : Interval) : Nat := (a.2 + 2 - a.1) / 2

/-- The exact worst-case component count takes the rounded-up half of
each original run length separately. -/
def componentStorage (initial : List Interval) : Nat :=
  ∑ a ∈ initial.toFinset, runCapacity a

theorem component_storage_bound (initial : List Interval) (normal : Normalized initial)
    (current : Finset Nat) (nested : current ⊆ points initial) :
    (starts current).card ≤ componentStorage initial := by
  let localPoints (a : Interval) := current ∩ Finset.Icc a.1 a.2
  have included : starts current ⊆ initial.toFinset.biUnion (fun a => starts (localPoints a)) := by
    intro point member
    obtain ⟨kept, boundary⟩ := Finset.mem_filter.mp member
    obtain ⟨a, inInitial, located⟩ := Finset.mem_biUnion.mp (nested kept)
    have localKept : point ∈ localPoints a := Finset.mem_inter.mpr ⟨kept, located⟩
    exact Finset.mem_biUnion.mpr ⟨a, inInitial, Finset.mem_filter.mpr
      ⟨localKept, boundary.imp id (fun outside inside => outside (Finset.mem_inter.mp inside).1)⟩⟩
  calc
    _ ≤ (initial.toFinset.biUnion (fun a => starts (localPoints a))).card :=
      Finset.card_le_card included
    _ ≤ ∑ a ∈ initial.toFinset, (starts (localPoints a)).card := Finset.card_biUnion_le
    _ ≤ componentStorage initial := by
      unfold componentStorage
      apply Finset.sum_le_sum
      intro a member
      have valid := normal.valid a (List.mem_toFinset.mp member)
      have cap := relative_storage_bound (Finset.Icc a.1 a.2) (localPoints a) Finset.inter_subset_right
      rw [starts_interval a valid, Finset.card_singleton, Nat.card_Icc] at cap
      unfold runCapacity
      omega

private def alternating (a : Interval) : Finset Nat :=
  (Finset.range (runCapacity a)).image (fun i => a.1 + 2 * i)

private theorem alternating_inside (a : Interval) :
    alternating a ⊆ Finset.Icc a.1 a.2 := by
  intro point member
  obtain ⟨i, index, rfl⟩ := Finset.mem_image.mp member
  have within := Finset.mem_range.mp index
  unfold runCapacity at within
  exact Finset.mem_Icc.mpr ⟨by omega, by omega⟩

theorem component_storage_attained (initial : List Interval) (normal : Normalized initial) :
    ∃ current : Finset Nat, current ⊆ points initial ∧
      (starts current).card = componentStorage initial := by
  let current := initial.toFinset.biUnion alternating
  have gaps := separated initial normal.ordered
  refine ⟨current, ?_, ?_⟩
  · intro point member
    obtain ⟨a, inInitial, inside⟩ := Finset.mem_biUnion.mp member
    exact Finset.mem_biUnion.mpr ⟨a, inInitial, alternating_inside a inside⟩
  · have allStarts : starts current = current := by
      ext point
      refine ⟨fun member => (Finset.mem_filter.mp member).1, fun member => ?_⟩
      refine Finset.mem_filter.mpr ⟨member, ?_⟩
      by_cases zero : point = 0
      · exact Or.inl zero
      right
      intro prev
      obtain ⟨a, inA, pointA⟩ := Finset.mem_biUnion.mp member
      obtain ⟨b, inB, prevB⟩ := Finset.mem_biUnion.mp prev
      by_cases same : a = b
      · subst b
        obtain ⟨i, _, pos⟩ := Finset.mem_image.mp pointA
        obtain ⟨j, _, neg⟩ := Finset.mem_image.mp prevB
        omega
      · have here := Finset.mem_Icc.mp (alternating_inside a pointA)
        have prior := Finset.mem_Icc.mp (alternating_inside b prevB)
        rcases gaps a inA b inB same with earlier | later <;> omega
    have apart : (initial.toFinset : Set Interval).PairwiseDisjoint alternating := by
      intro a inA b inB distinct
      apply Finset.disjoint_left.mpr
      intro point inLeft inRight
      have here := Finset.mem_Icc.mp (alternating_inside a inLeft)
      have there := Finset.mem_Icc.mp (alternating_inside b inRight)
      rcases gaps a inA b inB distinct with earlier | later <;> omega
    rw [allStarts]
    change (initial.toFinset.biUnion alternating).card = _
    rw [Finset.card_biUnion apart]
    apply Finset.sum_congr rfl
    intro a _
    unfold alternating
    rw [Finset.card_image_of_injective _ (by
      intro i j equal
      change a.1 + 2 * i = a.1 + 2 * j at equal
      omega), Finset.card_range]

/-- A fixed list of masks, with work measured in endpoint-pair visits. -/
def refine (current : List Interval) : List (List Interval) → Scan
  | [] => ⟨current, 0⟩
  | mask :: rest =>
    let step := intersect current mask
    let suffix := refine step.intervals rest
    ⟨suffix.intervals, step.comparisons + suffix.comparisons⟩

structure Specification (root current : List Interval) (masks : List (List Interval))
    (result : Scan) : Prop where
  normalized : Normalized result.intervals
  contains_exactly : ∀ point, Covers result.intervals point ↔
    Covers current point ∧ ∀ mask ∈ masks, Covers mask point
  storage_le : result.intervals.length ≤ componentStorage root
  comparisons_le : result.comparisons ≤
    masks.length * componentStorage root + (masks.map fun mask => mask.length - 1).sum

theorem refine_spec (root current : List Interval) (masks : List (List Interval))
    (rootNorm : Normalized root) (currentNorm : Normalized current)
    (nested : points current ⊆ points root) (maskNorm : ∀ mask ∈ masks, Normalized mask) :
    Specification root current masks (refine current masks) := by
  induction masks generalizing current with
  | nil =>
    have cap := component_storage_bound root rootNorm (points current) nested
    rw [normalized_run_count current currentNorm] at cap
    exact ⟨currentNorm, by simp [refine], cap, by simp [refine]⟩
  | cons mask rest ih =>
    have normal := maskNorm mask List.mem_cons_self
    let step := intersect current mask
    have localSpec := intersection_spec current mask currentNorm normal
    have nextSubset : points step.intervals ⊆ points root := by
      change FiniteRunBounds.covered (intersect current mask).intervals.toFinset ⊆ points root
      rw [covered_intersection current mask currentNorm normal]
      exact Finset.inter_subset_left.trans nested
    have suffix := ih step.intervals localSpec.normalized nextSubset
      (fun mask member => maskNorm mask (List.mem_cons_of_mem _ member))
    refine ⟨suffix.normalized, ?_, suffix.storage_le, ?_⟩
    · intro point
      change Covers (refine step.intervals rest).intervals point ↔ _
      rw [suffix.contains_exactly, localSpec.contains_exactly]
      simp only [List.forall_mem_cons]
      tauto
    · have stageCap := component_storage_bound root rootNorm (points current) nested
      rw [normalized_run_count current currentNorm] at stageCap
      have stepWork : step.comparisons ≤ componentStorage root + (mask.length - 1) := by
        change (intersect current mask).comparisons ≤ _
        have localWork := localSpec.work_le
        by_cases nonempty : 0 < mask.length
        · have lengths : current.length + mask.length - 1 = current.length + (mask.length - 1) := by omega
          rw [lengths] at localWork
          exact localWork.trans (Nat.add_le_add_right stageCap _)
        · have empty : mask = [] := List.length_eq_zero_iff.mp (by omega)
          subst mask
          cases current <;> simp [intersect]
      change step.comparisons + (refine step.intervals rest).comparisons ≤ _
      simp only [List.length_cons, List.map_cons, List.sum_cons, Nat.add_mul, Nat.one_mul]
      have priorWork := suffix.comparisons_le
      omega

/-- The cardinality of the initial set pays for all run births across a
nested sequence, even when a later run overlaps an earlier one. -/
theorem cumulative_new_starts_le_deleted (stage : Nat → Finset Nat) (steps : Nat)
    (nested : ∀ i < steps, stage (i + 1) ⊆ stage i) :
    (∑ i ∈ Finset.range steps, ((starts (stage (i + 1))) \ starts (stage i)).card)
      ≤ (stage 0).card - (stage steps).card := by
  apply Nat.le_sub_of_add_le
  induction steps with
  | zero => simp
  | succ steps ih =>
    rw [Finset.sum_range_succ]
    have earlier := ih (fun i within => nested i (within.trans (Nat.lt_succ_self _)))
    have next := nested steps (Nat.lt_succ_self _)
    have charge := new_starts_le_deleted (stage steps) (stage (steps + 1)) next
    rw [Finset.card_sdiff_of_subset next] at charge
    have nextLe := Finset.card_le_card next
    omega

end Cryptopals.FiniteIntervalRefinementWork
