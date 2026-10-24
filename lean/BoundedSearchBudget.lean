import IncrementalBabyTable

set_option autoImplicit false

/-! Counted finite search and first-insert tables in an arbitrary commutative
group. Counts are abstract table/loop operations, not machine time or bytes. -/
namespace Cryptopals.BoundedSearchBudget

open IncrementalBabyTable

def firstSomeCount {α β : Type*} (test : α → Option β) : List α → Option β × Nat
  | [] => (none, 0)
  | value :: rest =>
      match test value with
      | some answer => (some answer, 1)
      | none =>
          let later := firstSomeCount test rest
          (later.1, later.2 + 1)

theorem first_some_result {α β : Type*} (test : α → Option β) (values : List α) :
    (firstSomeCount test values).1 = values.findSome? test := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      cases result : test value <;> simp [firstSomeCount, List.findSome?, result, ih]

theorem first_some_count_le {α β : Type*} (test : α → Option β) (values : List α) :
    (firstSomeCount test values).2 ≤ values.length := by
  induction values with
  | nil => exact Nat.le_refl _
  | cons value rest ih =>
      cases result : test value <;> simp only [firstSomeCount, result, List.length_cons]
      · exact Nat.add_le_add_right ih 1
      · omega

theorem failed_scan_counts_all {α β : Type*} (test : α → Option β) (values : List α)
    (absent : (firstSomeCount test values).1 = none) :
    (firstSomeCount test values).2 = values.length := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      cases result : test value with
      | some answer => simp [firstSomeCount, result] at absent
      | none =>
          have later : (firstSomeCount test rest).1 = none := by
            simpa only [firstSomeCount, result] using absent
          simpa only [firstSomeCount, result, List.length_cons] using congrArg (· + 1) (ih later)

def tableDomain {G : Type*} [Monoid G] [DecidableEq G] (base : G) (width : Nat) : Finset G :=
  (Finset.range width).image (fun index => base ^ index)

theorem table_domain_card_le {G : Type*} [Monoid G] [DecidableEq G] (base : G) (width : Nat) :
    (tableDomain base width).card ≤ width := by
  exact Finset.card_image_le.trans (by simp)

theorem table_domain_card_exact {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) (within : width ≤ orderOf base) :
    (tableDomain base width).card = width := by
  rw [tableDomain, Finset.card_image_iff.mpr]
  · simp
  · intro left leftIn right rightIn equal
    exact pow_injOn_Iio_orderOf
      (lt_of_lt_of_le (Finset.mem_range.mp leftIn) within)
      (lt_of_lt_of_le (Finset.mem_range.mp rightIn) within) equal

theorem table_domain_iff_lookup {G : Type*} [CommGroup G] [DecidableEq G]
    (base value : G) (width : Nat) :
    value ∈ tableDomain base width ↔ ∃ index, babyTable base width value = some index := by
  constructor
  · rintro member
    obtain ⟨index, within, equal⟩ := Finset.mem_image.mp member
    obtain ⟨chosen, found, _, _⟩ := ExecutableBoundedLog.baby_lookup_complete_min
      base value width index (Finset.mem_range.mp within) equal
    exact ⟨chosen, (baby_table_eq_lookup base width value).trans found⟩
  · rintro ⟨index, found⟩
    rw [baby_table_eq_lookup] at found
    have detail := ExecutableBoundedLog.baby_lookup_sound base value width index found
    exact Finset.mem_image.mpr ⟨index, Finset.mem_range.mpr detail.1, detail.2⟩

def buildWalkCounted {G : Type*} [CommGroup G] [DecidableEq G] (base : G) :
    Nat → ((G → Option Nat) × Option Nat) × Nat
  | 0 => ((fun _ => none, none), 0)
  | n + 1 =>
      let prior := buildWalkCounted base n
      match prior.1.2 with
      | some _ => prior
      | none =>
          match prior.1.1 (base ^ n) with
          | some _ => ((prior.1.1, some n), prior.2 + 1)
          | none => ((insertFirst prior.1.1 (base ^ n) n, none), prior.2 + 1)

theorem counted_walk_result {G : Type*} [CommGroup G] [DecidableEq G] (base : G) (width : Nat) :
    (buildWalkCounted base width).1 = buildWalk base width := by
  induction width with
  | zero => rfl
  | succ n ih =>
      simp only [buildWalkCounted, buildWalk]
      cases stopped : (buildWalkCounted base n).1.2 with
      | some index => simp [← ih, stopped]
      | none =>
          cases found : (buildWalkCounted base n).1.1 (base ^ n) <;>
            simp [← ih, stopped, found]

theorem counted_walk_cost_le {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) : (buildWalkCounted base width).2 ≤ width := by
  induction width with
  | zero => exact Nat.le_refl _
  | succ n ih =>
      simp only [buildWalkCounted]
      cases stopped : (buildWalkCounted base n).1.2 with
      | some index => simp only; omega
      | none =>
          cases found : (buildWalkCounted base n).1.1 (base ^ n) <;>
            simp only <;> omega

def boundedLogCounted {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat × Nat :=
  let width := Nat.sqrt upper + 1
  let prior := buildWalkCounted base width
  match prior.1.2 with
  | none =>
      let search := firstSomeCount (giantStepWithTable prior.1.1 base target upper width)
        (List.range width)
      (search.1, prior.2 + search.2)
  | some _ =>
      let answer := match prior.1.1 target with
        | none => none
        | some baby => if baby ≤ upper ∧ base ^ baby = target then some baby else none
      (answer, prior.2 + 1)

theorem counted_search_result {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) :
    (boundedLogCounted base target upper).1 = walkHostBoundedLog base target upper := by
  simp only [boundedLogCounted, walkHostBoundedLog, ← counted_walk_result]
  cases stopped : (buildWalkCounted base (Nat.sqrt upper + 1)).1.2 with
  | none => exact first_some_result _ _
  | some index => rfl

theorem counted_search_cost_le {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) :
    (boundedLogCounted base target upper).2 ≤ 2 * (Nat.sqrt upper + 1) := by
  have build := counted_walk_cost_le base (Nat.sqrt upper + 1)
  have scan := first_some_count_le
    (giantStepWithTable (buildWalkCounted base (Nat.sqrt upper + 1)).1.1
      base target upper (Nat.sqrt upper + 1)) (List.range (Nat.sqrt upper + 1))
  simp only [List.length_range] at scan
  simp only [boundedLogCounted]
  cases stopped : (buildWalkCounted base (Nat.sqrt upper + 1)).1.2 <;> simp only <;> omega

theorem counted_search_recovers {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (exponent upper : Nat) (within : exponent ≤ upper)
    (targetValue : target = base ^ exponent) (orderBound : upper < orderOf base) :
    (boundedLogCounted base target upper).1 = some exponent ∧
      (boundedLogCounted base target upper).2 ≤ 2 * (Nat.sqrt upper + 1) := by
  exact ⟨(counted_search_result base target upper).trans
    (walk_host_recovers_exponent base target exponent upper within targetValue orderBound),
    counted_search_cost_le base target upper⟩

theorem walk_search_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (exponent upper : Nat) (within : exponent ≤ upper)
    (targetValue : target = base ^ exponent) :
    ∃ answer, walkHostBoundedLog base target upper = some answer ∧
      answer ≤ upper ∧ base ^ answer = target := by
  rw [walk_host_eq_scan]
  cases repeated : firstRepeat base (Nat.sqrt upper + 1) with
  | none =>
      obtain ⟨answer, found, valid⟩ := ExecutableBoundedLog.bounded_log_complete
        base target exponent upper within targetValue
      exact ⟨answer, by simpa [hostBoundedLog, repeated, table_bounded_log_eq] using found, valid⟩
  | some later =>
      obtain ⟨detected, earlier, ordered, same⟩ :=
        first_repeat_sound base (Nat.sqrt upper + 1) later repeated
      obtain ⟨answer, found, answerWithin, equation⟩ :=
        early_repeat_table_complete base upper earlier later exponent same ordered detected
      have lookup : babyTable base later target = some answer := by
        simpa only [targetValue] using found
      have correct : base ^ answer = target := equation.trans targetValue.symm
      exact ⟨answer, by simp [hostBoundedLog, repeated, lookup, answerWithin, correct],
        answerWithin, correct⟩

theorem counted_search_none_iff {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) :
    (boundedLogCounted base target upper).1 = none ↔
      ¬ ∃ exponent ≤ upper, base ^ exponent = target := by
  rw [counted_search_result]
  constructor
  · rintro absent ⟨exponent, within, equation⟩
    obtain ⟨answer, found, _⟩ := walk_search_complete base target exponent upper within equation.symm
    rw [absent] at found
    cases found
  · intro impossible
    cases found : walkHostBoundedLog base target upper with
    | none => rfl
    | some answer =>
        have valid := walk_host_sound base target upper answer found
        exact False.elim (impossible ⟨answer, valid⟩)

end Cryptopals.BoundedSearchBudget
