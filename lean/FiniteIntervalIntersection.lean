import FiniteRunBounds

set_option autoImplicit false

/-! Intersection of two sorted lists of closed natural-number intervals,
counted by the number of pairs of heads examined. -/
namespace Cryptopals.FiniteIntervalIntersection

abbrev Interval := Nat × Nat

def Contains (interval : Interval) (point : Nat) : Prop :=
  interval.1 ≤ point ∧ point ≤ interval.2

def Covers (intervals : List Interval) (point : Nat) : Prop :=
  ∃ interval ∈ intervals, Contains interval point

def Before (left right : Interval) : Prop :=
  left.2 + 1 < right.1

structure Normalized (intervals : List Interval) : Prop where
  valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2
  ordered : intervals.Pairwise Before

private theorem normalized_tail {head : Interval} {tail : List Interval}
    (valid : Normalized (head :: tail)) : Normalized tail :=
  ⟨fun interval member => valid.valid interval (List.mem_cons_of_mem _ member), valid.ordered.tail⟩

theorem covers_finset (intervals : List Interval) (point : Nat) :
    Covers intervals point ↔ point ∈ FiniteRunBounds.covered intervals.toFinset := by
  simp only [Covers, FiniteRunBounds.covered, Finset.mem_biUnion, List.mem_toFinset, Contains, Finset.mem_Icc]

private theorem covers_cons (head : Interval) (tail : List Interval) (point : Nat) :
    Covers (head :: tail) point ↔ Contains head point ∨ Covers tail point := by
  constructor
  · rintro ⟨interval, member, inside⟩
    rcases List.mem_cons.mp member with rfl | older
    · exact Or.inl inside
    · exact Or.inr ⟨interval, older, inside⟩
  · rintro (inside | ⟨interval, member, inside⟩)
    · exact ⟨head, List.mem_cons_self, inside⟩
    · exact ⟨interval, List.mem_cons_of_mem _ member, inside⟩

structure Scan where
  intervals : List Interval
  comparisons : Nat

private def emit (left right : Interval) (rest : Scan) : Scan :=
  let meet := (max left.1 right.1, min left.2 right.2)
  ⟨if meet.1 ≤ meet.2 then meet :: rest.intervals else rest.intervals, rest.comparisons + 1⟩

def intersect (left right : List Interval) : Scan :=
  match left, right with
  | [], _ | _, [] => ⟨[], 0⟩
  | a :: leftTail, b :: rightTail =>
    if a.2 ≤ b.2 then emit a b (intersect leftTail (b :: rightTail))
    else emit a b (intersect (a :: leftTail) rightTail)
termination_by left.length + right.length
decreasing_by all_goals simp_wf

private theorem emit_comm (left right : Interval) (rest : Scan) :
    emit left right rest = emit right left rest := by
  simp only [emit, max_comm left.1, min_comm left.2]

private theorem emit_covers (a b : Interval) (rest : Scan) (point : Nat) :
    Covers (emit a b rest).intervals point ↔ (Contains a point ∧ Contains b point) ∨ Covers rest.intervals point := by
  let meet := (max a.1 b.1, min a.2 b.2)
  have both : Contains meet point ↔ Contains a point ∧ Contains b point := by
    change (max a.1 b.1 ≤ point ∧ point ≤ min a.2 b.2) ↔ _
    simp only [Contains, max_le_iff, le_min_iff]
    tauto
  change Covers (if meet.1 ≤ meet.2 then meet :: rest.intervals else rest.intervals) point ↔ _
  by_cases valid : meet.1 ≤ meet.2
  · rw [ite_eq_left valid, covers_cons, both]
  · rw [ite_eq_right valid]
    have missing : ¬(Contains a point ∧ Contains b point) := by
      intro atBoth
      obtain ⟨lo, hi⟩ := both.mpr atBoth
      exact valid (lo.trans hi)
    simp only [missing, false_or]

private theorem emit_normalized (a b : Interval) (rest : Scan) (prior : Normalized rest.intervals)
    (later : ∀ interval ∈ rest.intervals, min a.2 b.2 + 1 < interval.1) : Normalized (emit a b rest).intervals := by
  let meet := (max a.1 b.1, min a.2 b.2)
  change Normalized (if meet.1 ≤ meet.2 then meet :: rest.intervals else rest.intervals)
  by_cases valid : meet.1 ≤ meet.2
  · rw [ite_eq_left valid]
    refine ⟨?_, List.pairwise_cons.mpr ⟨later, prior.ordered⟩⟩
    intro interval member
    rcases List.mem_cons.mp member with rfl | remaining
    · exact valid
    · exact prior.valid _ remaining
  · rwa [ite_eq_right valid]

private theorem emit_length (a b : Interval) (rest : Scan) (within : rest.intervals.length ≤ rest.comparisons) :
    (emit a b rest).intervals.length ≤ (emit a b rest).comparisons := by
  dsimp only [emit]
  split
  · exact Nat.succ_le_succ within
  · exact within.trans (Nat.le_succ _)

structure Specification (left right : List Interval) (result : Scan) : Prop where
  contains_exactly : ∀ point, Covers result.intervals point ↔ Covers left point ∧ Covers right point
  normalized : Normalized result.intervals
  output_le_work : result.intervals.length ≤ result.comparisons
  work_le : result.comparisons ≤ left.length + right.length - 1

private theorem swap_spec {left right : List Interval} {result : Scan}
    (prior : Specification right left result) : Specification left right result :=
  ⟨fun point => (prior.contains_exactly point).trans and_comm, prior.normalized,
    prior.output_le_work, by simpa only [Nat.add_comm] using prior.work_le⟩

private theorem discard_left (a b : Interval) (left right : List Interval) (rest : Scan)
    (leftOrder : (a :: left).Pairwise Before) (rightOrder : (b :: right).Pairwise Before)
    (earlier : a.2 ≤ b.2) (prior : Specification left (b :: right) rest) :
    Specification (a :: left) (b :: right) (emit a b rest) := by
  refine ⟨?_, ?_, emit_length a b rest prior.output_le_work, ?_⟩
  · intro point
    rw [emit_covers, prior.contains_exactly point, covers_cons a]
    constructor
    · rintro (⟨inA, inB⟩ | ⟨inLeft, inRight⟩)
      · exact ⟨Or.inl inA, (covers_cons b right point).mpr (Or.inl inB)⟩
      · exact ⟨Or.inr inLeft, inRight⟩
    · rintro ⟨inA | inLeft, inRight⟩
      · have rightCases := (covers_cons b right point).mp inRight
        rcases rightCases with inB | ⟨other, member, inside⟩
        · exact Or.inl ⟨inA, inB⟩
        · have gap := (List.pairwise_cons.mp rightOrder).1 other member
          have upper := inA.2
          have lower := inside.1
          unfold Before at gap
          omega
      · exact Or.inr ⟨inLeft, inRight⟩
  · apply emit_normalized a b rest prior.normalized
    intro interval member
    have valid := prior.normalized.valid interval member
    have inside : Covers rest.intervals interval.1 := ⟨interval, member, le_rfl, valid⟩
    obtain ⟨source, inLeft, sourceContains⟩ := ((prior.contains_exactly _).mp inside).1
    have ordered := (List.pairwise_cons.mp leftOrder).1 source inLeft
    have lower := sourceContains.1
    unfold Before at ordered
    omega
  · have count := prior.work_le
    change rest.comparisons + 1 ≤ (a :: left).length + (b :: right).length - 1
    simp only [List.length_cons] at count ⊢
    omega

theorem intersection_spec (left right : List Interval)
    (leftValid : Normalized left) (rightValid : Normalized right) :
    Specification left right (intersect left right) := by
  cases left with
  | nil =>
    rw [intersect]
    exact ⟨by simp [Covers], ⟨by simp, List.Pairwise.nil⟩, Nat.le_refl _, Nat.zero_le _⟩
  | cons a left =>
    cases right with
    | nil =>
      rw [intersect]
      · exact ⟨by simp [Covers], ⟨by simp, List.Pairwise.nil⟩, Nat.le_refl _, Nat.zero_le _⟩
      · simp
    | cons b right =>
      rw [intersect]
      by_cases earlier : a.2 ≤ b.2
      · rw [ite_eq_left earlier]
        exact discard_left a b left right _ leftValid.ordered rightValid.ordered earlier
          (intersection_spec left (b :: right) (normalized_tail leftValid) rightValid)
      · rw [ite_eq_right earlier, emit_comm a b]
        apply swap_spec
        apply discard_left b a right left _ rightValid.ordered leftValid.ordered (Nat.le_of_lt (Nat.lt_of_not_ge earlier))
        exact swap_spec (intersection_spec (a :: left) right leftValid (normalized_tail rightValid))
termination_by left.length + right.length
decreasing_by all_goals (simp_wf; simp_all only [List.length_cons]; omega)

theorem covered_intersection (left right : List Interval)
    (leftValid : Normalized left) (rightValid : Normalized right) :
    FiniteRunBounds.covered (intersect left right).intervals.toFinset =
      FiniteRunBounds.covered left.toFinset ∩ FiniteRunBounds.covered right.toFinset := by
  ext point
  simpa only [Finset.mem_inter, covers_finset] using
    (intersection_spec left right leftValid rightValid).contains_exactly point

/-- A single covering interval realizes the comparison and output bounds. -/
theorem intersect_covering_interval (intervals : List Interval) (outer : Interval)
    (inside : ∀ interval ∈ intervals,
      outer.1 ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 ≤ outer.2) :
    intersect intervals [outer] = ⟨intervals, intervals.length⟩ := by
  induction intervals with
  | nil => simp [intersect]
  | cons interval rest ih =>
    obtain ⟨least, nonempty, greatest⟩ := inside interval List.mem_cons_self
    rw [intersect, ite_eq_left greatest, ih (fun i hi => inside i (List.mem_cons_of_mem _ hi))]
    simp only [emit, max_eq_left least, min_eq_left greatest, ite_eq_left nonempty, List.length_cons]

end Cryptopals.FiniteIntervalIntersection
