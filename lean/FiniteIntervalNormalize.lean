import FiniteIntervalWork

set_option autoImplicit false

/-! On-demand normalization of valid closed natural-number intervals sorted
by lower endpoint. Each pull merges one run of overlapping or adjacent
intervals. Work counts source inspections, including boundary probes. -/
namespace Cryptopals.FiniteIntervalNormalize

open FiniteIntervalIntersection FiniteIntervalWork

def Ordered (source : List Interval) : Prop :=
  (∀ span ∈ source, span.1 ≤ span.2) ∧
    source.Pairwise (fun first second => first.1 ≤ second.1)

private theorem ordered_tail {head : Interval} {tail : List Interval}
    (ordered : Ordered (head :: tail)) : Ordered tail :=
  ⟨fun span member => ordered.1 span (List.mem_cons_of_mem _ member), ordered.2.tail⟩

structure Batch where
  span : Interval
  remaining : List Interval
  inspections : Nat

def scan : Interval → Nat → List Interval → Batch
  | active, visited, [] => ⟨active, [], visited + 1⟩
  | active, visited, head :: tail =>
    if head.1 ≤ active.2 + 1 then
      scan (active.1, max active.2 head.2) (visited + 1) tail
    else
      ⟨active, head :: tail, visited + 1⟩

theorem scan_accounting (active : Interval) (visited : Nat) (rest : List Interval) :
    let batch := scan active visited rest
    batch.remaining.length ≤ rest.length ∧
      batch.inspections + batch.remaining.length = visited + rest.length + 1 := by
  induction rest generalizing active visited with
  | nil => simp [scan]
  | cons head tail ih =>
    by_cases adjacent : head.1 ≤ active.2 + 1
    · let merged : Interval := (active.1, max active.2 head.2)
      have accounting := ih merged (visited + 1)
      simp only [scan, ite_eq_left adjacent, List.length_cons]
      change (scan merged (visited + 1) tail).remaining.length ≤ tail.length + 1 ∧
        (scan merged (visited + 1) tail).inspections +
          (scan merged (visited + 1) tail).remaining.length = visited + (tail.length + 1) + 1
      refine ⟨accounting.1.trans (Nat.le_succ _), ?_⟩
      have count := accounting.2
      omega
    · simp only [scan, ite_eq_right adjacent, List.length_cons]
      exact ⟨Nat.le_refl _, by omega⟩

private theorem cover_cons (head : Interval) (tail : List Interval) (point : Nat) :
    Covers (head :: tail) point ↔ Contains head point ∨ Covers tail point := by
  simp [Covers]

private theorem merge_contains (a b : Interval) (point : Nat)
    (starts : a.1 ≤ b.1) (adjacent : b.1 ≤ a.2 + 1) :
    Contains (a.1, max a.2 b.2) point ↔ Contains a point ∨ Contains b point := by
  constructor
  · intro member
    by_cases within : point ≤ a.2
    · exact Or.inl ⟨member.1, within⟩
    · have upper : point ≤ max a.2 b.2 := member.2
      have lower : b.1 ≤ point := by omega
      exact Or.inr ⟨lower, (le_max_iff.mp upper).resolve_left within⟩
  · rintro (left | right)
    · exact ⟨left.1, left.2.trans (le_max_left _ _)⟩
    · exact ⟨starts.trans right.1, right.2.trans (le_max_right _ _)⟩

private theorem merge_covers (a b : Interval) (tail : List Interval) (point : Nat)
    (starts : a.1 ≤ b.1) (adjacent : b.1 ≤ a.2 + 1) :
    Covers ((a.1, max a.2 b.2) :: tail) point ↔ Covers (a :: b :: tail) point := by
  simp only [cover_cons, merge_contains a b point starts adjacent, or_assoc]

structure BatchSpec (active : Interval) (rest : List Interval) (batch : Batch) : Prop where
  valid : batch.span.1 ≤ batch.span.2
  left_eq : batch.span.1 = active.1
  tail_ordered : Ordered batch.remaining
  after : ∀ span ∈ batch.remaining, Before batch.span span
  covers : ∀ point, Covers (batch.span :: batch.remaining) point ↔ Covers (active :: rest) point

theorem scan_spec (active : Interval) (visited : Nat) (rest : List Interval)
    (ordered : Ordered (active :: rest)) :
    BatchSpec active rest (scan active visited rest) := by
  induction rest generalizing active visited with
  | nil =>
    exact ⟨ordered.1 active List.mem_cons_self, rfl, ordered_tail ordered,
      by simp [scan], fun _ => Iff.rfl⟩
  | cons head tail ih =>
    have follows := ordered_tail ordered
    by_cases adjacent : head.1 ≤ active.2 + 1
    · let merged : Interval := (active.1, max active.2 head.2)
      have activeValid := ordered.1 active List.mem_cons_self
      have mergedOrder : Ordered (merged :: tail) := by
        refine ⟨?_, List.pairwise_cons.mpr ⟨?_, follows.2.tail⟩⟩
        · intro span member
          rcases List.mem_cons.mp member with rfl | later
          · exact activeValid.trans (le_max_left _ _)
          · exact follows.1 span (List.mem_cons_of_mem _ later)
        · intro span later
          exact (List.pairwise_cons.mp ordered.2).1 span (List.mem_cons_of_mem _ later)
      have found := ih merged (visited + 1) mergedOrder
      simp only [scan, ite_eq_left adjacent]
      refine ⟨found.valid, found.left_eq, found.tail_ordered, found.after, ?_⟩
      intro point
      have starts := (List.pairwise_cons.mp ordered.2).1 head List.mem_cons_self
      exact (found.covers point).trans (merge_covers active head tail point starts adjacent)
    · simp only [scan, ite_eq_right adjacent]
      refine ⟨ordered.1 active List.mem_cons_self, rfl, follows, ?_, fun _ => Iff.rfl⟩
      intro span member
      have gap : active.2 + 1 < head.1 := Nat.lt_of_not_ge adjacent
      rcases List.mem_cons.mp member with rfl | later
      · exact gap
      · exact gap.trans_le ((List.pairwise_cons.mp follows.2).1 span later)

def pull : ChargedPull (List Interval)
  | [] => (none, 1)
  | head :: tail =>
    let batch := scan head 0 tail
    (some (batch.span, batch.remaining), batch.inspections + 1)

theorem pull_progress {source : List Interval} {head : Interval} {next : List Interval}
    (emitted : forget pull source = some (head, next)) : next.length < source.length := by
  cases source with
  | nil => simp [forget, pull] at emitted
  | cons first rest =>
    change some ((scan first 0 rest).span, (scan first 0 rest).remaining) = some (head, next) at emitted
    have remaining : (scan first 0 rest).remaining = next :=
      congrArg Prod.snd (Option.some.inj emitted)
    rw [← remaining]
    exact Nat.lt_succ_of_le (scan_accounting first 0 rest).1

def potential (source : List Interval) : Nat :=
  2 * source.length + 1

theorem pull_affordable : Affordable pull potential := by
  intro source
  cases source with
  | nil => exact Nat.le_refl _
  | cons head tail =>
    let batch := scan head 0 tail
    change batch.inspections + 1 + (2 * batch.remaining.length + 1) ≤
      2 * (tail.length + 1) + 1
    have accounting := scan_accounting head 0 tail
    change batch.remaining.length ≤ tail.length ∧
      batch.inspections + batch.remaining.length = 0 + tail.length + 1 at accounting
    obtain ⟨width, charge⟩ := accounting
    omega

def normalize (source : List Interval) : List Interval :=
  match _emitted : forget pull source with
  | none => []
  | some (head, next) => head :: normalize next
termination_by source.length
decreasing_by exact pull_progress _emitted

theorem pull_follows : FiniteIntervalSupply.Follows (forget pull) normalize := by
  intro source
  rw [normalize]
  cases forget pull source <;> rfl

structure NormalizationSpec (source result : List Interval) : Prop where
  normalized : Normalized result
  covers : ∀ point, Covers result point ↔ Covers source point
  length_le : result.length ≤ source.length

theorem normalize_spec (source : List Interval) (ordered : Ordered source) :
    NormalizationSpec source (normalize source) := by
  cases source with
  | nil =>
    have exhausted : forget pull [] = none := rfl
    rw [normalize, exhausted]
    exact ⟨⟨by simp, List.Pairwise.nil⟩, fun _ => Iff.rfl, Nat.le_refl _⟩
  | cons head tail =>
    let batch := scan head 0 tail
    have emitted : forget pull (head :: tail) = some (batch.span, batch.remaining) := rfl
    have batchSpec := scan_spec head 0 tail ordered
    have next := normalize_spec batch.remaining batchSpec.tail_ordered
    rw [normalize, emitted]
    change NormalizationSpec (head :: tail) (batch.span :: normalize batch.remaining)
    refine ⟨⟨?_, List.pairwise_cons.mpr ⟨?_, next.normalized.ordered⟩⟩, ?_, ?_⟩
    · intro span member
      rcases List.mem_cons.mp member with rfl | later
      · exact batchSpec.valid
      · exact next.normalized.valid span later
    · intro span member
      have inResult : Covers (normalize batch.remaining) span.1 :=
        ⟨span, member, le_rfl, next.normalized.valid span member⟩
      obtain ⟨original, part, lower, _⟩ := (next.covers span.1).mp inResult
      exact (batchSpec.after original part).trans_le lower
    · intro point
      rw [cover_cons, next.covers point, ← cover_cons]
      exact batchSpec.covers point
    · exact Nat.succ_le_succ (next.length_le.trans (scan_accounting head 0 tail).1)
termination_by source.length
decreasing_by
  subst source
  exact pull_progress emitted

abbrev Family := FiniteIntervalSweep.Sources

theorem family_points (sources : Family) (ordered : ∀ row ∈ sources, Ordered row) :
    FiniteIntervalSweep.points (sources.map normalize) = FiniteIntervalSweep.points sources := by
  ext point
  rw [FiniteIntervalSweep.mem_points, FiniteIntervalSweep.mem_points]
  constructor
  · intro all
    refine ⟨fun vacant => all.1 (by simp [vacant]), ?_⟩
    intro row member
    exact ((normalize_spec row (ordered row member)).covers point).mp
      (all.2 (normalize row) (List.mem_map.mpr ⟨row, member, rfl⟩))
  · intro all
    refine ⟨fun vacant => all.1 (List.map_eq_nil_iff.mp vacant), ?_⟩
    intro row member
    obtain ⟨original, part, rfl⟩ := List.mem_map.mp member
    exact ((normalize_spec original (ordered original part)).covers point).mpr (all.2 original part)

theorem family_size (sources : Family) (ordered : ∀ row ∈ sources, Ordered row) :
    FiniteIntervalSweep.size (sources.map normalize) ≤ FiniteIntervalSweep.size sources := by
  induction sources with
  | nil => exact Nat.le_refl _
  | cons head tail ih =>
    exact Nat.add_le_add (normalize_spec head (ordered head List.mem_cons_self)).length_le
      (ih (fun row member => ordered row (List.mem_cons_of_mem _ member)))

theorem potential_sum (sources : Family) :
    FiniteIntervalSupply.quotaSum potential sources = 2 * FiniteIntervalSweep.size sources + sources.length := by
  induction sources with
  | nil => rfl
  | cons head tail ih =>
    change (2 * head.length + 1) + FiniteIntervalSupply.quotaSum potential tail =
      2 * (head.length + FiniteIntervalSweep.size tail) + (tail.length + 1)
    rw [ih]
    omega

def solveRows (sources : Family) : WorkReport :=
  solveWithWork pull List.length sources

theorem solve_rows_spec (sources : Family) (ordered : ∀ row ∈ sources, Ordered row) :
    WorkSpec sources (2 * FiniteIntervalSweep.size sources + sources.length) (solveRows sources) := by
  have normal : FiniteIntervalSweep.Normal (sources.map normalize) := by
    intro row member
    obtain ⟨original, part, rfl⟩ := List.mem_map.mp member
    exact (normalize_spec original (ordered original part)).normalized
  have certified : WorkSpec (sources.map normalize)
      (FiniteIntervalSupply.quotaSum potential sources) (solveRows sources) :=
    solve_with_work_spec pull normalize pull_follows List.length potential pull_progress pull_affordable sources normal
  rw [potential_sum] at certified
  have samePoints := family_points sources ordered
  have sameAnswer : FiniteIntervalSweep.Specification sources (solveRows sources).answer.result := by
    have spec := certified.answer.answer
    refine ⟨?_, ?_, spec.rounds_le.trans (family_size sources ordered), ?_⟩
    · rw [spec.count_exact, samePoints]
    · simpa only [samePoints] using spec.least_exact
    · simpa only [List.length_map] using spec.visits_le
  have pullsBound := certified.answer.pulls_le
  rw [List.length_map] at pullsBound
  exact ⟨⟨sameAnswer, by simpa only [List.length_map] using certified.answer.pulls_exact,
      pullsBound.trans (Nat.add_le_add_left (family_size sources ordered) _)⟩,
    certified.source_le,
    by simpa only [List.length_map] using certified.update_le,
    by simpa only [List.length_map] using certified.total_le⟩

end Cryptopals.FiniteIntervalNormalize
