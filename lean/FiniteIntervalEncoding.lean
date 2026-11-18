import FiniteIntervalIntersection

set_option autoImplicit false
set_option Elab.async false

/-! Encode a bounded Boolean predicate as disjoint maximal intervals.
The cost counts predicate evaluations and interval head comparisons. -/
namespace Cryptopals.FiniteIntervalEncoding

open FiniteIntervalIntersection

structure Encoding where
  intervals : List Interval
  probes : Nat

private def prependMarked (first : Nat) (suffix : List Interval) : List Interval :=
  match suffix with
  | [] => [(first, first)]
  | next :: rest =>
      if next.1 = first + 1 then (first, next.2) :: rest
      else (first, first) :: suffix

def scan (marked : Nat → Bool) (first : Nat) : Nat → Encoding
  | 0 => ⟨[], 0⟩
  | size + 1 =>
      let suffix := scan marked (first + 1) size
      ⟨if marked first then prependMarked first suffix.intervals else suffix.intervals, suffix.probes + 1⟩

private theorem covers_cons (head : Interval) (tail : List Interval) (point : Nat) :
    Covers (head :: tail) point ↔ Contains head point ∨ Covers tail point := by
  simp only [Covers, List.mem_cons, or_and_right, exists_or, exists_eq_left]

private theorem prepend_marked_spec (first : Nat) (suffix : List Interval) (normal : Normalized suffix)
    (later : ∀ interval ∈ suffix, first < interval.1) :
    Normalized (prependMarked first suffix) ∧
      ∀ point, Covers (prependMarked first suffix) point ↔ point = first ∨ Covers suffix point := by
  have singleton (point : Nat) : Contains (first, first) point ↔ point = first := by
    change first ≤ point ∧ point ≤ first ↔ point = first
    omega
  cases suffix with
  | nil =>
    refine ⟨⟨by simp [prependMarked], by simp [prependMarked]⟩, fun point => ?_⟩
    rw [prependMarked, covers_cons, singleton]
  | cons next rest =>
    have bounds := normal.valid next List.mem_cons_self
    have nextLater := later next List.mem_cons_self
    obtain ⟨gap, remaining⟩ := List.pairwise_cons.mp normal.ordered
    by_cases adjacent : next.1 = first + 1
    · rw [prependMarked, ite_eq_left adjacent]
      refine ⟨⟨?_, List.pairwise_cons.mpr ⟨gap, remaining⟩⟩, fun point => ?_⟩
      · intro interval member
        rcases List.mem_cons.mp member with rfl | old
        · change first ≤ next.2
          omega
        · exact normal.valid interval (List.mem_cons_of_mem next old)
      · have merged : Contains (first, next.2) point ↔ point = first ∨ Contains next point := by
          simp only [Contains]
          omega
        simp only [covers_cons, merged, or_assoc]
    · rw [prependMarked, ite_eq_right adjacent]
      refine ⟨⟨?_, List.pairwise_cons.mpr ⟨?_, normal.ordered⟩⟩, fun point => ?_⟩
      · intro interval member
        rcases List.mem_cons.mp member with rfl | old
        · exact le_rfl
        · exact normal.valid interval old
      · intro interval member
        change first + 1 < interval.1
        rcases List.mem_cons.mp member with rfl | old
        · omega
        · have separated := gap interval old
          unfold Before at separated
          omega
      · rw [covers_cons, singleton]

structure Specification (marked : Nat → Bool) (first size : Nat) (result : Encoding) : Prop where
  normalized : Normalized result.intervals
  contains_exactly : ∀ point, Covers result.intervals point ↔
    first ≤ point ∧ point < first + size ∧ marked point = true
  probes_eq : result.probes = size

theorem scan_spec (marked : Nat → Bool) (first size : Nat) :
    Specification marked first size (scan marked first size) := by
  induction size generalizing first with
  | zero =>
    refine ⟨⟨by simp [scan], by simp [scan]⟩, fun point => ?_, rfl⟩
    simp [scan, Covers]
    omega
  | succ size ih =>
    let suffix := scan marked (first + 1) size
    have prior : Specification marked (first + 1) size suffix := ih (first + 1)
    have later (interval : Interval) (member : interval ∈ suffix.intervals) : first < interval.1 :=
      ((prior.contains_exactly _).mp
        ⟨interval, member, le_rfl, prior.normalized.valid interval member⟩).1
    have withFirst := prepend_marked_spec first suffix.intervals prior.normalized later
    have probes : suffix.probes + 1 = size + 1 := congrArg (· + 1) prior.probes_eq
    have partition (point : Nat) :
        (point = first ∧ marked point = true) ∨
            (first + 1 ≤ point ∧ point < first + 1 + size ∧ marked point = true) ↔
          first ≤ point ∧ point < first + (size + 1) ∧ marked point = true := by
      constructor
      · rintro (⟨rfl, yes⟩ | ⟨lower, upper, yes⟩) <;> exact ⟨by omega, by omega, yes⟩
      · rintro ⟨lower, upper, yes⟩
        by_cases atFirst : point = first
        · exact Or.inl ⟨atFirst, yes⟩
        · exact Or.inr ⟨by omega, by omega, yes⟩
    rw [scan]
    change Specification marked first (size + 1)
      ⟨if marked first then prependMarked first suffix.intervals else suffix.intervals, suffix.probes + 1⟩
    by_cases take : marked first = true
    · simp only [take, ite_true]
      refine ⟨withFirst.1, fun point => ?_, probes⟩
      rw [withFirst.2 point, prior.contains_exactly point, ← partition point]
      exact or_congr (⟨fun equal => ⟨equal, equal.symm ▸ take⟩, And.left⟩) Iff.rfl
    · rw [ite_eq_right take]
      refine ⟨prior.normalized, fun point => ?_, probes⟩
      rw [prior.contains_exactly point, ← partition point]
      have absent : ¬ (point = first ∧ marked point = true) := by rintro ⟨rfl, yes⟩; exact take yes
      simp only [absent, false_or]

abbrev markedPoints (marked : Nat → Bool) (size : Nat) : Finset Nat :=
  (Finset.range size).filter fun point => marked point = true

theorem scan_set (marked : Nat → Bool) (size : Nat) :
    FiniteRunBounds.covered (scan marked 0 size).intervals.toFinset = markedPoints marked size := by
  ext point
  rw [← covers_finset, (scan_spec marked 0 size).contains_exactly]
  simp

private theorem separated (intervals : List Interval) (ordered : intervals.Pairwise Before) :
    FiniteRunBounds.Separated intervals.toFinset := by
  induction intervals with
  | nil => simp [FiniteRunBounds.Separated]
  | cons head tail ih =>
    obtain ⟨gap, rest⟩ := List.pairwise_cons.mp ordered
    intro a ha b hb different
    simp only [List.mem_toFinset, List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · exact (different rfl).elim
    · exact Or.inl (gap b hb)
    · exact Or.inr (gap a ha)
    · exact ih rest a (List.mem_toFinset.mpr ha) b (List.mem_toFinset.mpr hb) different

private theorem normalized_nodup (intervals : List Interval) (normal : Normalized intervals) : intervals.Nodup := by
  induction intervals with
  | nil => exact List.nodup_nil
  | cons head tail ih =>
    obtain ⟨earlier, ordered⟩ := List.pairwise_cons.mp normal.ordered
    refine List.nodup_cons.mpr ⟨fun duplicate => ?_, ih ⟨fun x mem => normal.valid x (List.mem_cons_of_mem _ mem), ordered⟩⟩
    have nonempty := normal.valid head List.mem_cons_self
    have gap := earlier head duplicate
    unfold Before at gap
    omega

theorem scan_length (marked : Nat → Bool) (size : Nat) :
    (scan marked 0 size).intervals.length = (FiniteRunBounds.starts (markedPoints marked size)).card := by
  let intervals := (scan marked 0 size).intervals
  have valid := (scan_spec marked 0 size).normalized
  have unique := normalized_nodup intervals valid
  rw [← scan_set marked size, FiniteRunBounds.starts_covered_card _
    (fun interval mem => valid.valid interval (List.mem_toFinset.mp mem))
    (separated intervals valid.ordered), List.toFinset_card_of_nodup unique]

theorem scan_length_bound (marked : Nat → Bool) (size : Nat) :
    (scan marked 0 size).intervals.length ≤
      min (markedPoints marked size).card (size - (markedPoints marked size).card + 1) := by
  rw [scan_length]
  exact FiniteRunBounds.starts_le _ _ (Finset.filter_subset _ _)

theorem scan_length_bound_attained (size count : Nat) (within : count ≤ size) :
    ∃ marked : Nat → Bool, (markedPoints marked size).card = count ∧
      (scan marked 0 size).intervals.length = min count (size - count + 1) := by
  obtain ⟨points, fits, card, runs⟩ := FiniteRunBounds.starts_bound_attained size count within
  let marked (point : Nat) := decide (point ∈ points)
  have exactSet : markedPoints marked size = points := by
    ext point
    simp only [markedPoints, Finset.mem_filter, marked, decide_eq_true_eq]
    exact ⟨And.right, fun member => ⟨fits member, member⟩⟩
  exact ⟨marked, by rw [exactSet, card], by rw [scan_length, exactSet, runs]⟩

theorem scan_intersection (left : List Interval) (normal : Normalized left) (marked : Nat → Bool) (size : Nat) :
    let encoding := scan marked 0 size
    let result := intersect left encoding.intervals
    (∀ point, Covers result.intervals point ↔ Covers left point ∧ point < size ∧ marked point = true) ∧
      Normalized result.intervals ∧ encoding.probes = size ∧
      result.comparisons ≤ left.length + (size + 1) / 2 - 1 := by
  let encoding := scan marked 0 size
  have encoded := scan_spec marked 0 size
  have meet := intersection_spec left encoding.intervals normal encoded.normalized
  refine ⟨fun point => ?_, meet.normalized, encoded.probes_eq, ?_⟩
  · rw [meet.contains_exactly point, encoded.contains_exactly point]
    simp
  · have length := scan_length_bound marked size
    have byPoints := length.trans (min_le_left _ _)
    have byGaps := length.trans (min_le_right _ _)
    have fits : (markedPoints marked size).card ≤ size := by
      simpa only [Finset.card_range] using
        Finset.card_le_card (Finset.filter_subset (fun point => marked point = true) (Finset.range size))
    have cap : encoding.intervals.length ≤ (size + 1) / 2 := by
      change (scan marked 0 size).intervals.length ≤ (size + 1) / 2
      omega
    exact meet.work_le.trans (Nat.sub_le_sub_right (Nat.add_le_add_left cap left.length) 1)

end Cryptopals.FiniteIntervalEncoding
