import FiniteIntervalIntersection

set_option autoImplicit false

/-! A bounded sweep of supplied normalized finite interval lists. The sweep
keeps one cursor per input list and returns a count and least point. -/
namespace Cryptopals.FiniteIntervalSweep

open FiniteIntervalIntersection

abbrev Sources := List (List Interval)

def Common (sources : Sources) (point : Nat) : Prop :=
  sources ≠ [] ∧ ∀ row ∈ sources, Covers row point

abbrev Normal (sources : Sources) : Prop := ∀ row ∈ sources, Normalized row

def size (sources : Sources) : Nat :=
  (sources.map List.length).sum

structure Frontier where
  window : Interval
  remaining : Sources

structure Read where
  frontier : Option Frontier
  visits : Nat

private def addHead (head : Interval) (tail : List Interval) (rest : Sources)
    (prior : Frontier) : Frontier :=
  if head.2 ≤ prior.window.2 then
    ⟨(max head.1 prior.window.1, head.2), tail :: rest⟩
  else
    ⟨(max head.1 prior.window.1, prior.window.2), (head :: tail) :: prior.remaining⟩

/-- Visit at most one head per list. A successful pass discards the head
with the least right endpoint, with the first list winning ties. -/
def read (sources : Sources) : Read :=
  match sources with
  | [] => ⟨none, 0⟩
  | [] :: _ => ⟨none, 1⟩
  | [head :: tail] => ⟨some ⟨head, [tail]⟩, 1⟩
  | (head :: tail) :: row :: rest =>
    let prior := read (row :: rest)
    ⟨prior.frontier.map (addHead head tail (row :: rest)), prior.visits + 1⟩

theorem read_visits_le (sources : Sources) :
    (read sources).visits ≤ sources.length := by
  induction sources with
  | nil => simp [read]
  | cons row rest ih =>
    cases row with
    | nil => simp [read]
    | cons head tail =>
      cases rest with
      | nil => simp [read]
      | cons next suffix => simpa [read, Nat.add_comm] using Nat.succ_le_succ ih

theorem read_none_iff (sources : Sources) :
    (read sources).frontier = none ↔ sources = [] ∨ [] ∈ sources := by
  induction sources with
  | nil => simp [read]
  | cons row rest ih =>
    cases row with
    | nil => simp [read]
    | cons head tail =>
      cases rest with
      | nil => simp [read]
      | cons next suffix =>
        simp [read, ih]

private theorem row_tail_norm {head : Interval} {tail : List Interval}
    (normal : Normalized (head :: tail)) : Normalized tail :=
  ⟨fun interval member => normal.valid interval (List.mem_cons_of_mem _ member), normal.ordered.tail⟩

private theorem covers_cons (head : Interval) (tail : List Interval) (point : Nat) :
    Covers (head :: tail) point ↔ Contains head point ∨ Covers tail point := by
  simp [Covers]

private theorem tail_above (head : Interval) (tail : List Interval) (point : Nat)
    (normal : Normalized (head :: tail)) (member : Covers tail point) :
    head.2 + 1 < point := by
  obtain ⟨interval, inside, cover⟩ := member
  exact ((List.pairwise_cons.mp normal.ordered).1 interval inside).trans_le cover.1

private theorem head_covers (head : Interval) (tail : List Interval) (point : Nat)
    (normal : Normalized (head :: tail)) (below : point ≤ head.2 + 1) :
    Covers (head :: tail) point ↔ Contains head point := by
  rw [covers_cons]
  exact or_iff_left_of_imp (fun member => (Nat.not_lt_of_ge below (tail_above head tail point normal member)).elim)

private theorem common_cons (row : List Interval) (rest : Sources) (point : Nat)
    (nonempty : rest ≠ []) :
    Common (row :: rest) point ↔ Covers row point ∧ Common rest point := by
  simp [Common, nonempty]

/-- The cut takes one head, leaves every other input list unchanged, and
computes the exact common window at or below the cut. -/
structure FrontierSpec (sources : Sources) (front : Frontier) : Prop where
  pivot : ∃ before : Sources, ∃ head : Interval, ∃ tail : List Interval, ∃ after : Sources,
    sources = before ++ (head :: tail) :: after ∧
      front.remaining = before ++ tail :: after ∧ front.window.2 = head.2
  remaining_normal : Normal front.remaining
  below_exact : ∀ point ≤ front.window.2 + 1,
    Common sources point ↔ Contains front.window point

private theorem head_window (a b : Interval) (point : Nat) :
    Contains (max a.1 b.1, min a.2 b.2) point ↔ Contains a point ∧ Contains b point := by
  simp only [Contains, max_le_iff, le_min_iff]
  tauto

theorem read_frontier (sources : Sources) (normal : Normal sources) (front : Frontier)
    (computed : (read sources).frontier = some front) :
    FrontierSpec sources front := by
  induction sources generalizing front with
  | nil => simp [read] at computed
  | cons row rest ih =>
    cases row with
    | nil => simp [read] at computed
    | cons head tail =>
      have headNormal := normal (head :: tail) List.mem_cons_self
      have restNormal : Normal rest := fun row member => normal row (List.mem_cons_of_mem _ member)
      cases rest with
      | nil =>
        simp only [read, Option.some.injEq] at computed
        subst front
        refine ⟨⟨[], head, tail, [], rfl, rfl, rfl⟩, ?_, ?_⟩
        · intro item member
          have same : item = tail := List.mem_singleton.mp member
          subst item
          exact row_tail_norm headNormal
        · intro point within
          simpa [Common] using head_covers head tail point headNormal within
      | cons row rest =>
        cases original : (read (row :: rest)).frontier with
        | none => simp [read, original] at computed
        | some prior =>
          have sub := ih restNormal prior original
          simp only [read, original, Option.map_some, Option.some.injEq] at computed
          subst front
          by_cases earlier : head.2 ≤ prior.window.2
          · rw [addHead, ite_eq_left earlier]
            refine ⟨⟨[], head, tail, row :: rest, rfl, rfl, rfl⟩, ?_, ?_⟩
            · intro item member
              rcases List.mem_cons.mp member with rfl | inRest
              · exact row_tail_norm headNormal
              · exact restNormal item inRest
            · intro point within
              have headInside := head_covers head tail point headNormal within
              have priorInside := sub.below_exact point (by simpa using within.trans (Nat.add_le_add_right earlier 1))
              rw [common_cons _ _ _ (by simp), headInside, priorInside]
              simpa only [min_eq_left earlier] using (head_window head prior.window point).symm
          · have later := Nat.le_of_lt (Nat.lt_of_not_ge earlier)
            rw [addHead, ite_eq_right earlier]
            obtain ⟨before, pivot, pivotTail, after, restEq, nextEq, rightEq⟩ := sub.pivot
            refine ⟨⟨(head :: tail) :: before, pivot, pivotTail, after,
              by simp only [List.cons_append, restEq], by simp only [List.cons_append, nextEq], rightEq⟩, ?_, ?_⟩
            · intro item member
              rcases List.mem_cons.mp member with rfl | inRest
              · exact headNormal
              · exact sub.remaining_normal item inRest
            · intro point within
              have headInside := head_covers head tail point headNormal (within.trans (Nat.add_le_add_right later 1))
              rw [common_cons _ _ _ (by simp), headInside, sub.below_exact point within]
              simpa only [min_eq_right later] using (head_window head prior.window point).symm

theorem frontier_size {sources : Sources} {front : Frontier} (spec : FrontierSpec sources front) :
    size front.remaining + 1 = size sources ∧ front.remaining.length = sources.length := by
  obtain ⟨before, head, tail, after, original, remaining, _⟩ := spec.pivot
  rw [original, remaining]
  simp [size, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]

private theorem common_pivot (before after : Sources) (row : List Interval) (point : Nat) :
    Common (before ++ row :: after) point ↔
      Covers row point ∧ ∀ other ∈ before ++ after, Covers other point := by
  constructor
  · intro all
    refine ⟨all.2 row (List.mem_append.mpr (Or.inr List.mem_cons_self)), ?_⟩
    intro other member
    rcases List.mem_append.mp member with first | last
    · exact all.2 other (List.mem_append.mpr (Or.inl first))
    · exact all.2 other (List.mem_append.mpr (Or.inr (List.mem_cons_of_mem _ last)))
  · rintro ⟨covers, rest⟩
    refine ⟨by simp, ?_⟩
    intro other member
    rcases List.mem_append.mp member with first | last
    · exact rest other (List.mem_append.mpr (Or.inl first))
    · rcases List.mem_cons.mp last with rfl | last
      · exact covers
      · exact rest other (List.mem_append.mpr (Or.inr last))

theorem frontier_partition {sources : Sources} {front : Frontier}
    (normal : Normal sources) (spec : FrontierSpec sources front) :
    (∀ point, Common sources point ↔ Contains front.window point ∨ Common front.remaining point) ∧
      (∀ point, Common front.remaining point → front.window.2 + 1 < point) := by
  obtain ⟨before, head, tail, after, original, remaining, right⟩ := spec.pivot
  have headNormal : Normalized (head :: tail) := by
    apply normal
    rw [original]
    exact List.mem_append.mpr (Or.inr List.mem_cons_self)
  have later (point : Nat) (member : Common front.remaining point) : front.window.2 + 1 < point := by
    rw [remaining, common_pivot] at member
    rw [right]
    exact tail_above head tail point headNormal member.1
  refine ⟨?_, later⟩
  intro point
  by_cases within : point ≤ front.window.2 + 1
  · rw [spec.below_exact point within]
    exact (or_iff_left_of_imp (fun member => (Nat.not_lt_of_ge within (later point member)).elim)).symm
  · have absent : ¬ Contains front.window point := fun h => within (h.2.trans (Nat.le_succ _))
    have noHead : ¬ Contains head point := by
      intro member
      apply within
      rw [right]
      exact member.2.trans (Nat.le_succ _)
    rw [or_iff_right absent, original, remaining, common_pivot, common_pivot, covers_cons, or_iff_right noHead]

noncomputable def points (sources : Sources) : Finset Nat := by
  classical
  exact match sources with
    | [] => ∅
    | row :: rest => (FiniteRunBounds.covered row.toFinset).filter (Common (row :: rest))

theorem mem_points (sources : Sources) (point : Nat) :
    point ∈ points sources ↔ Common sources point := by
  classical
  cases sources with
  | nil => simp [points, Common]
  | cons row rest =>
    rw [points, Finset.mem_filter]
    exact and_iff_right_of_imp (fun common => (covers_finset row point).mp (common.2 row List.mem_cons_self))

theorem frontier_points {sources : Sources} {front : Frontier}
    (normal : Normal sources) (spec : FrontierSpec sources front) :
    points sources = Finset.Icc front.window.1 front.window.2 ∪ points front.remaining ∧
      Disjoint (Finset.Icc front.window.1 front.window.2) (points front.remaining) := by
  have partition := frontier_partition normal spec
  constructor
  · ext point
    simpa only [mem_points, Finset.mem_union, Finset.mem_Icc, Contains] using partition.1 point
  · apply Finset.disjoint_left.mpr
    intro point inside outside
    have upper := (Finset.mem_Icc.mp inside).2
    have later := partition.2 point ((mem_points _ _).mp outside)
    omega

structure Report where
  count : Nat
  least : Option Nat
  rounds : Nat
  visits : Nat

def empty : Report := ⟨0, none, 0, 0⟩

def append (first second : Report) : Report :=
  ⟨first.count + second.count, first.least.or second.least, first.rounds + second.rounds,
    first.visits + second.visits⟩

private def slice (front : Frontier) (visits : Nat) : Report :=
  ⟨front.window.2 + 1 - front.window.1,
    if front.window.1 ≤ front.window.2 then some front.window.1 else none, 1, visits⟩

/-- Tail recursion over the supplied lists. Completed windows contribute
only their length and, for the first nonempty window, their least point. -/
def sweep : Nat → Sources → Report → Report
  | 0, _, result => result
  | fuel + 1, sources, result =>
    let pass := read sources
    match pass.frontier with
    | none => append result ⟨0, none, 0, pass.visits⟩
    | some front => sweep fuel front.remaining (append result (slice front pass.visits))

private theorem append_empty (result : Report) : append empty result = result := by
  cases result
  simp [append, empty, Option.or]

private theorem empty_append (result : Report) : append result empty = result := by
  cases result with
  | mk count least rounds visits =>
    cases least <;> simp [append, empty, Option.or]

private theorem append_assoc (a b c : Report) : append (append a b) c = append a (append b c) := by
  cases a with
  | mk count least rounds visits =>
    cases least <;> simp [append, Option.or, Nat.add_assoc]

theorem sweep_accumulator (fuel : Nat) (sources : Sources) (result : Report) :
    sweep fuel sources result = append result (sweep fuel sources empty) := by
  induction fuel generalizing sources result with
  | zero => simp [sweep, empty_append]
  | succ fuel ih =>
    cases resultOfRead : (read sources).frontier with
    | none => simp [sweep, resultOfRead, append_empty]
    | some front =>
      simp only [sweep, resultOfRead, append_empty]
      rw [ih front.remaining (append result (slice front (read sources).visits)),
        ih front.remaining (slice front (read sources).visits), append_assoc]

def Least (answer : Option Nat) (set : Finset Nat) : Prop :=
  match answer with
  | none => set = ∅
  | some point => point ∈ set ∧ ∀ other ∈ set, point ≤ other

structure Specification (sources : Sources) (result : Report) : Prop where
  count_exact : result.count = (points sources).card
  least_exact : Least result.least (points sources)
  rounds_le : result.rounds ≤ size sources
  visits_le : result.visits ≤ (result.rounds + 1) * sources.length

private theorem no_common (sources : Sources) (missing : sources = [] ∨ [] ∈ sources) :
    points sources = ∅ := by
  apply Finset.eq_empty_iff_forall_notMem.mpr
  intro point member
  have all := (mem_points sources point).mp member
  rcases missing with noSources | emptyRow
  · exact all.1 noSources
  · obtain ⟨_, impossible, _⟩ := all.2 [] emptyRow
    exact List.not_mem_nil impossible

private theorem zero_size_no_common (sources : Sources) (zero : size sources = 0) :
    points sources = ∅ := by
  cases sources with
  | nil => exact no_common [] (Or.inl rfl)
  | cons row rest =>
    have rowEmpty : row = [] := by
      apply List.length_eq_zero_iff.mp
      have both : row.length + size rest = 0 := zero
      omega
    exact no_common _ (Or.inr (List.mem_cons.mpr (Or.inl rowEmpty.symm)))

theorem sweep_spec (fuel : Nat) (sources : Sources)
    (normal : Normal sources) (enough : size sources ≤ fuel) :
    Specification sources (sweep fuel sources empty) := by
  induction fuel generalizing sources with
  | zero =>
    have vacant := zero_size_no_common sources (Nat.eq_zero_of_le_zero enough)
    exact ⟨by simp [sweep, empty, vacant], vacant, Nat.zero_le _, Nat.zero_le _⟩
  | succ fuel ih =>
    have visited := read_visits_le sources
    cases computed : (read sources).frontier with
    | none =>
      have vacant := no_common sources ((read_none_iff sources).mp computed)
      simp only [sweep, computed, append_empty]
      exact ⟨by simp [vacant], vacant, Nat.zero_le _, by simpa using visited⟩
    | some front =>
      have frontier := read_frontier sources normal front computed
      obtain ⟨decrease, width⟩ := frontier_size frontier
      have enoughLater : size front.remaining ≤ fuel := by omega
      let later := sweep fuel front.remaining empty
      have next := ih front.remaining frontier.remaining_normal enoughLater
      have split := frontier_points normal frontier
      have partition := frontier_partition normal frontier
      change Specification sources (sweep (fuel + 1) sources empty)
      simp only [sweep, computed, append_empty]
      rw [sweep_accumulator]
      change Specification sources (append (slice front (read sources).visits) later)
      refine ⟨?_, ?_, ?_, ?_⟩
      · change front.window.2 + 1 - front.window.1 + later.count = _
        rw [split.1, Finset.card_union_of_disjoint split.2, Nat.card_Icc, next.count_exact]
      · change Least ((slice front (read sources).visits).least.or later.least) (points sources)
        by_cases valid : front.window.1 ≤ front.window.2
        · have firstMember : front.window.1 ∈ Finset.Icc front.window.1 front.window.2 :=
            Finset.mem_Icc.mpr ⟨le_rfl, valid⟩
          simp only [slice, ite_eq_left valid, Option.or, Least]
          rw [split.1]
          refine ⟨Finset.mem_union_left _ firstMember, ?_⟩
          intro point member
          rcases Finset.mem_union.mp member with inside | after
          · exact (Finset.mem_Icc.mp inside).1
          · have bound := partition.2 point ((mem_points _ _).mp after)
            omega
        · have windowEmpty : Finset.Icc front.window.1 front.window.2 = ∅ := by
            apply Finset.eq_empty_iff_forall_notMem.mpr
            intro point member
            have inside := Finset.mem_Icc.mp member
            exact valid (inside.1.trans inside.2)
          simp only [slice, ite_eq_right valid, Option.or, split.1, windowEmpty, Finset.empty_union]
          exact next.least_exact
      · change 1 + later.rounds ≤ size sources
        have bound : later.rounds ≤ size front.remaining := next.rounds_le
        omega
      · change (read sources).visits + later.visits ≤ (1 + later.rounds + 1) * sources.length
        have bound : later.visits ≤ (later.rounds + 1) * front.remaining.length := next.visits_le
        rw [width] at bound
        rw [show 1 + later.rounds + 1 = (later.rounds + 1) + 1 by omega,
          Nat.add_mul, Nat.one_mul]
        omega

def solve (sources : Sources) : Report :=
  sweep (size sources) sources empty

theorem solve_spec (sources : Sources) (normal : Normal sources) :
    Specification sources (solve sources) :=
  sweep_spec (size sources) sources normal (Nat.le_refl _)

end Cryptopals.FiniteIntervalSweep
