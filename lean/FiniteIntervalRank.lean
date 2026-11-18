import FiniteIntervalIntersection

set_option autoImplicit false

/-! Cardinality and a decreasing rank for refinements of finite interval
lists. The rank is computed from endpoints without enumerating points. -/
namespace Cryptopals.FiniteIntervalRank

open FiniteIntervalIntersection

abbrev points (intervals : List Interval) : Finset Nat :=
  FiniteRunBounds.covered intervals.toFinset

def pointCount : List Interval → Nat
  | [] => 0
  | interval :: tail => interval.2 + 1 - interval.1 + pointCount tail

/-- The excess number of represented points over one. A retained witness
rules out the empty case when interpreting zero rank. -/
def rank (intervals : List Interval) : Nat :=
  pointCount intervals - 1

private theorem points_cons (head : Interval) (tail : List Interval) :
    points (head :: tail) = Finset.Icc head.1 head.2 ∪ points tail := by
  simp only [points, List.toFinset_cons, FiniteRunBounds.covered, Finset.biUnion_insert]

theorem point_count_eq_card (intervals : List Interval) (ordered : intervals.Pairwise Before) :
    pointCount intervals = (points intervals).card := by
  induction intervals with
  | nil => simp [pointCount, FiniteRunBounds.covered]
  | cons head tail ih =>
    have separate : Disjoint (Finset.Icc head.1 head.2) (points tail) := by
      apply Finset.disjoint_left.mpr
      intro point inside tailMember
      obtain ⟨later, member, lower, _⟩ := (covers_finset tail point).mpr tailMember
      have gap := (List.pairwise_cons.mp ordered).1 later member
      have upper := (Finset.mem_Icc.mp inside).2
      unfold Before at gap
      omega
    rw [pointCount, points_cons, Finset.card_union_of_disjoint separate, Nat.card_Icc, ih ordered.tail]

theorem intervals_le_point_count (intervals : List Interval) (normalized : Normalized intervals) :
    intervals.length ≤ pointCount intervals := by
  induction intervals with
  | nil => exact Nat.le_refl _
  | cons head tail ih =>
    have valid := normalized.valid head List.mem_cons_self
    have later : Normalized tail :=
      ⟨fun interval member => normalized.valid interval (List.mem_cons_of_mem _ member), normalized.ordered.tail⟩
    have tailBound := ih later
    simp only [List.length_cons, pointCount]
    omega

theorem rank_le_range (intervals : List Interval) (size : Nat) (ordered : intervals.Pairwise Before)
    (bounded : points intervals ⊆ Finset.range size) :
    rank intervals ≤ size - 1 := by
  have cardBound := Finset.card_le_card bounded
  rw [Finset.card_range] at cardBound
  rw [rank, point_count_eq_card intervals ordered]
  exact Nat.sub_le_sub_right cardBound 1

theorem rank_zero_iff_singleton (intervals : List Interval) (ordered : intervals.Pairwise Before) (witness : Nat)
    (kept : witness ∈ points intervals) :
    rank intervals = 0 ↔ points intervals = {witness} := by
  rw [rank, point_count_eq_card intervals ordered]
  refine ⟨fun zero => ?_, fun exactSet => by rw [exactSet, Finset.card_singleton]⟩
  have contained : ({witness} : Finset Nat) ⊆ points intervals := by
    intro point member
    rw [Finset.mem_singleton] at member
    rwa [member]
  have atMostOne : (points intervals).card ≤ 1 := by omega
  exact (Finset.eq_of_subset_of_card_le contained (atMostOne.trans_eq (Finset.card_singleton witness).symm)).symm

theorem refinement_rank (before after : List Interval)
    (beforeOrdered : before.Pairwise Before) (afterOrdered : after.Pairwise Before)
    (nested : points after ⊆ points before) (nonempty : (points after).Nonempty) :
    rank after ≤ rank before ∧ rank before - rank after = (points before \ points after).card ∧
      (rank after = rank before ↔ points after = points before) := by
  have afterPositive := nonempty.card_pos
  have cardBound := Finset.card_le_card nested
  rw [rank, rank, point_count_eq_card before beforeOrdered, point_count_eq_card after afterOrdered,
    Finset.card_sdiff_of_subset nested]
  refine ⟨by omega, by omega, ?_⟩
  constructor
  · intro same
    exact Finset.eq_of_subset_of_card_le nested (by omega)
  · intro same
    rw [same]

theorem intersection_rank (left right : List Interval) (leftNorm : Normalized left)
    (rightNorm : Normalized right) (witness : Nat) (inLeft : Covers left witness) (inRight : Covers right witness) :
    let result := (intersect left right).intervals
    rank result ≤ rank left ∧ rank left - rank result = (points left \ points right).card ∧
      (rank result = rank left ↔ points left ⊆ points right) := by
  intro result
  have scan := intersection_spec left right leftNorm rightNorm
  have exactSet : points result = points left ∩ points right :=
    covered_intersection left right leftNorm rightNorm
  have nested : points result ⊆ points left := by
    rw [exactSet]
    exact Finset.inter_subset_left
  have retained : (points result).Nonempty :=
    ⟨witness, (covers_finset result witness).mp ((scan.contains_exactly witness).mpr ⟨inLeft, inRight⟩)⟩
  obtain ⟨smaller, drop, equal⟩ :=
    refinement_rank left result leftNorm.ordered scan.normalized.ordered nested retained
  have removed : points left \ points result = points left \ points right := by
    rw [exactSet]
    ext point
    simp only [Finset.mem_sdiff, Finset.mem_inter]
    tauto
  rw [removed] at drop
  refine ⟨smaller, drop, equal.trans ?_⟩
  rw [exactSet]
  constructor
  · intro eq point member
    have both : point ∈ points left ∩ points right := by rwa [eq]
    exact (Finset.mem_inter.mp both).2
  · intro includes
    apply Finset.Subset.antisymm Finset.inter_subset_left
    intro point member
    exact Finset.mem_inter.mpr ⟨member, includes member⟩

theorem strict_refinements_le (stage : Nat → List Interval) (steps : Nat)
    (ordered : (stage 0).Pairwise Before) (nonempty : (points (stage steps)).Nonempty)
    (strict : ∀ i < steps, points (stage (i + 1)) ⊂ points (stage i)) :
    steps ≤ rank (stage 0) := by
  have descend := FiniteRunBounds.strict_descent_bound (fun i => points (stage i)) steps strict
  have positive := nonempty.card_pos
  rw [rank, point_count_eq_card (stage 0) ordered]
  omega

end Cryptopals.FiniteIntervalRank
