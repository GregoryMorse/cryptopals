import ExecutableBoundedLog

/-! An extensional model of the hosts' first-insert baby-step dictionaries.
    The function-valued map avoids committing the proof to either Python's or
    C#'s hash-table representation. Entries are inserted in walk order, and
    an existing exponent is never replaced by a later duplicate. -/
namespace Cryptopals.IncrementalBabyTable

open Cryptopals.ExecutableBoundedLog

/-- Insert a point only when it has not already been seen. -/
def insertFirst {G : Type*} [DecidableEq G]
    (entries : G → Option Nat) (point : G) (index : Nat) : G → Option Nat :=
  fun query => (entries query).or (if point = query then some index else none)

/-- The walk inserts the identity at index zero and successive powers after it. -/
def babyTable {G : Type*} [Monoid G] [DecidableEq G]
    (base : G) : Nat → G → Option Nat
  | 0 => fun _ => none
  | n + 1 => insertFirst (babyTable base n) (base ^ n) n

theorem insert_first_preserves {G : Type*} [DecidableEq G]
    (entries : G → Option Nat) (point query : G) (index earlier : Nat)
    (found : entries query = some earlier) :
    insertFirst entries point index query = some earlier := by
  simp [insertFirst, found]

theorem insert_first_new {G : Type*} [DecidableEq G]
    (entries : G → Option Nat) (point : G) (index : Nat)
    (absent : entries point = none) :
    insertFirst entries point index point = some index := by
  simp [insertFirst, absent]

/-- The incremental first-insert map returns the same earliest exponent as
    the ordered finite lookup used by the bounded-log correctness proof. -/
theorem baby_table_eq_lookup {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) (value : G) :
    babyTable base width value = babyLookup base width value := by
  induction width with
  | zero => simp [babyTable, babyLookup]
  | succ n ih =>
    rw [babyTable, insertFirst, ih]
    simp [babyLookup, List.range_succ, List.find?_append,
      List.find?_singleton]

/-- Before a repeated point is inserted, its original entry is retained. -/
theorem repeated_point_keeps_first {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (earlier later : Nat)
    (earlierWithin : earlier < later)
    (repeated : base ^ earlier = base ^ later) :
    babyTable base (later + 1) (base ^ later) =
      babyTable base later (base ^ later) := by
  obtain ⟨first, found, _, _⟩ :=
    baby_lookup_complete_min base (base ^ later) later earlier
      earlierWithin repeated
  have tableFound : babyTable base later (base ^ later) = some first := by
    simpa [baby_table_eq_lookup] using found
  simp [babyTable, insertFirst, tableFound]

/-- The host's early-repeat target lookup inherits the subgroup-coverage
    theorem for the first-match table, without inserting the repeated point. -/
theorem early_repeat_table_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (upper earlier later exponent : Nat)
    (repeated : base ^ earlier = base ^ later)
    (ordered : earlier < later)
    (detected : later < Nat.sqrt upper + 1) :
    ∃ baby, babyTable base later (base ^ exponent) = some baby ∧
      baby ≤ upper ∧ base ^ baby = base ^ exponent := by
  obtain ⟨baby, found, within, correct⟩ :=
    early_repeat_lookup_complete base upper earlier later exponent
      repeated ordered detected
  exact ⟨baby, (baby_table_eq_lookup base later _).trans found,
    within, correct⟩

/-- The search uses the incrementally built map for each giant step. -/
def tableGiantStep {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper width giant : Nat) : Option Nat :=
  match babyTable base width (target / base ^ (giant * width)) with
  | none => none
  | some baby =>
    let candidate := giant * width + baby
    if candidate ≤ upper ∧ base ^ candidate = target then some candidate else none

def tableBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  (List.range width).findSome? (tableGiantStep base target upper width)

theorem table_giant_step_eq {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper width giant : Nat) :
    tableGiantStep base target upper width giant =
      giantStep base target upper width giant := by
  rw [tableGiantStep, giantStep, baby_table_eq_lookup]
  rfl

theorem table_bounded_log_eq {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) :
    tableBoundedLog base target upper = boundedLog base target upper := by
  change List.findSome?
      (tableGiantStep base target upper (Nat.sqrt upper + 1))
      (List.range (Nat.sqrt upper + 1)) =
    List.findSome?
      (giantStep base target upper (Nat.sqrt upper + 1))
      (List.range (Nat.sqrt upper + 1))
  congr 1
  funext giant
  exact table_giant_step_eq base target upper (Nat.sqrt upper + 1) giant

theorem table_bounded_log_recovers_exponent {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    tableBoundedLog base target upper = some exponent := by
  rw [table_bounded_log_eq]
  exact bounded_log_recovers_exponent base target exponent upper
    within targetValue orderBound


/-- The first baby-walk index whose point is already present. -/
def firstRepeat {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) : Option Nat :=
  (List.range width).find? (fun index =>
    (babyTable base index (base ^ index)).isSome)

theorem first_repeat_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width later : Nat)
    (found : firstRepeat base width = some later) :
    later < width ∧ ∃ earlier, earlier < later ∧
      base ^ earlier = base ^ later := by
  have detail := List.find?_range_eq_some.mp found
  have present : (babyTable base later (base ^ later)).isSome := by
    simpa [firstRepeat] using detail.1
  cases lookup : babyTable base later (base ^ later) with
  | none => simp [lookup] at present
  | some earlier =>
    have sound := baby_lookup_sound base (base ^ later) later earlier
      (by simpa [baby_table_eq_lookup] using lookup)
    exact ⟨List.mem_range.mp detail.2.1, earlier, sound.1, sound.2⟩

/-- No repeated point means the host completes the full baby table. -/
theorem first_repeat_none {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat)
    (absent : firstRepeat base width = none) :
    ∀ index < width, babyTable base index (base ^ index) = none := by
  intro index within
  have missing := (List.find?_range_eq_none.mp absent) index within
  cases lookup : babyTable base index (base ^ index) with
  | none => rfl
  | some baby => simp [lookup] at missing

/-- One additional walk step preserves the first earlier duplicate. -/
theorem first_repeat_succ {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) :
    firstRepeat base (width + 1) =
      (firstRepeat base width).or
        (if (babyTable base width (base ^ width)).isSome then
          some width else none) := by
  unfold firstRepeat
  rw [List.range_succ, List.find?_append]
  simp [List.find?_singleton]

/-- A direct model of the hosts' insertion loop: after the first repeat it
    retains the prefix table and no longer inserts further points. -/
def buildWalk {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) : Nat → (G → Option Nat) × Option Nat
  | 0 => (fun _ => none, none)
  | n + 1 =>
    let prior := buildWalk base n
    match prior.2 with
    | some _ => prior
    | none =>
      match prior.1 (base ^ n) with
      | some _ => (prior.1, some n)
      | none => (insertFirst prior.1 (base ^ n) n, none)

/-- The mutating loop and the finite first-repeat specification agree on the
    retained table and the exact stopping index. -/
theorem build_walk_spec {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) :
    buildWalk base width =
      match firstRepeat base width with
      | none => (babyTable base width, none)
      | some later => (babyTable base later, some later) := by
  induction width with
  | zero => rfl
  | succ n ih =>
    rw [buildWalk, ih, first_repeat_succ]
    cases repeatFound : firstRepeat base n with
    | some earlier => simp
    | none =>
      cases lookup : babyTable base n (base ^ n) with
      | none => simp [lookup, babyTable]
      | some earlier => simp [lookup]

/-- The abstract host stops at the first repeat, otherwise it scans every
    giant step. A returned candidate is checked in either branch. -/
def hostBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  match firstRepeat base width with
  | none => tableBoundedLog base target upper
  | some later =>
    match babyTable base later target with
    | none => none
    | some baby =>
      if baby ≤ upper ∧ base ^ baby = target then some baby else none

theorem host_bounded_log_recovers_exponent {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    hostBoundedLog base target upper = some exponent := by
  cases repeatFound : firstRepeat base (Nat.sqrt upper + 1) with
  | none =>
    simp only [hostBoundedLog, repeatFound]
    exact table_bounded_log_recovers_exponent base target exponent upper
      within targetValue orderBound
  | some later =>
    obtain ⟨detected, earlier, ordered, repeated⟩ :=
      first_repeat_sound base (Nat.sqrt upper + 1) later repeatFound
    obtain ⟨baby, lookup, babyWithin, babyValue⟩ :=
      early_repeat_table_complete base upper earlier later exponent
        repeated ordered detected
    have targetLookup : babyTable base later target = some baby := by
      simpa [targetValue] using lookup
    have babyCorrect : base ^ baby = target := babyValue.trans targetValue.symm
    have exact : baby = exponent :=
      pow_injOn_Iio_orderOf
        (lt_of_le_of_lt babyWithin orderBound)
        (lt_of_le_of_lt within orderBound)
        babyValue
    have accepted : baby ≤ upper ∧ base ^ baby = target :=
      ⟨babyWithin, babyCorrect⟩
    simpa [hostBoundedLog, repeatFound, targetLookup, accepted]
      using congrArg some exact


/-- A giant step queries the dictionary produced by the walk. -/
def giantStepWithTable {G : Type*} [CommGroup G] [DecidableEq G]
    (entries : G → Option Nat) (base target : G)
    (upper width giant : Nat) : Option Nat :=
  match entries (target / base ^ (giant * width)) with
  | none => none
  | some baby =>
    let candidate := giant * width + baby
    if candidate ≤ upper ∧ base ^ candidate = target then some candidate else none

/-- Direct loop-based fallback: the giant scan uses the very table built by
    the baby walk, or the retained prefix when the baby walk repeats. -/
def walkHostBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  let state := buildWalk base width
  match state.2 with
  | none =>
    (List.range width).findSome?
      (giantStepWithTable state.1 base target upper width)
  | some _ =>
    match state.1 target with
    | none => none
    | some baby =>
      if baby ≤ upper ∧ base ^ baby = target then some baby else none

theorem walk_host_eq_scan {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) :
    walkHostBoundedLog base target upper = hostBoundedLog base target upper := by
  simp only [walkHostBoundedLog, hostBoundedLog, build_walk_spec]
  cases repeatFound : firstRepeat base (Nat.sqrt upper + 1) with
  | some later => simp
  | none => rfl

theorem host_bounded_log_sound {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (upper candidate : Nat)
    (found : hostBoundedLog base target upper = some candidate) :
    candidate ≤ upper ∧ base ^ candidate = target := by
  cases repeatFound : firstRepeat base (Nat.sqrt upper + 1) with
  | none =>
    simp only [hostBoundedLog, repeatFound] at found
    rw [table_bounded_log_eq] at found
    exact bounded_log_sound base target upper candidate found
  | some later =>
    simp only [hostBoundedLog, repeatFound] at found
    cases lookup : babyTable base later target with
    | none => simp [lookup] at found
    | some baby =>
      simp only [lookup] at found
      split_ifs at found with accepted
      · cases found
        exact accepted

theorem walk_host_sound {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (upper candidate : Nat)
    (found : walkHostBoundedLog base target upper = some candidate) :
    candidate ≤ upper ∧ base ^ candidate = target := by
  rw [walk_host_eq_scan] at found
  exact host_bounded_log_sound base target upper candidate found

theorem walk_host_recovers_exponent {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    walkHostBoundedLog base target upper = some exponent := by
  rw [walk_host_eq_scan]
  exact host_bounded_log_recovers_exponent base target exponent upper
    within targetValue orderBound

/-- The kangaroo fallback divides out the published lower endpoint and
    searches the resulting zero-based interval with the direct table walk. -/
def walkHostShiftedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (lower upper : Nat) : Option Nat :=
  (walkHostBoundedLog base (target / base ^ lower) (upper - lower)).map
    (lower + ·)

theorem walk_host_shifted_sound {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (lower upper candidate : Nat)
    (ordered : lower ≤ upper)
    (found : walkHostShiftedLog base target lower upper = some candidate) :
    lower ≤ candidate ∧ candidate ≤ upper ∧
      base ^ candidate = target := by
  cases result : walkHostBoundedLog base (target / base ^ lower)
      (upper - lower) with
  | none => simp [walkHostShiftedLog, result] at found
  | some offset =>
    have checked := walk_host_sound base (target / base ^ lower)
      (upper - lower) offset result
    simp only [walkHostShiftedLog, result, Option.map_some] at found
    cases found
    refine ⟨by omega, by omega, ?_⟩
    rw [pow_add, checked.2]
    simp [div_eq_mul_inv, mul_left_comm]

theorem walk_host_shifted_recovers_exponent {G : Type*}
    [CommGroup G] [DecidableEq G] (base target : G)
    (lower upper exponent : Nat)
    (bounds : lower ≤ exponent ∧ exponent ≤ upper)
    (targetValue : target = base ^ exponent)
    (orderBound : upper - lower < orderOf base) :
    walkHostShiftedLog base target lower upper = some exponent := by
  have shiftedTarget :
      target / base ^ lower = base ^ (exponent - lower) := by
    rw [targetValue, show exponent = lower + (exponent - lower) by omega,
      pow_add]
    simp [div_eq_mul_inv]
  have found := walk_host_recovers_exponent base
    (target / base ^ lower) (exponent - lower) (upper - lower)
    (Nat.sub_le_sub_right bounds.2 lower) shiftedTarget orderBound
  simp [walkHostShiftedLog, found]
  omega

private def twoUnit : (ZMod 101)ˣ :=
  ZMod.unitOfCoprime 2 (by decide)

/-- Matches the hosts' nonzero-lower-bound multiplicative regression case. -/
theorem shifted_multiplicative_fixture :
    walkHostShiftedLog twoUnit (twoUnit ^ 10) 5 40 = some 10 := by
  decide +kernel

/-- The same host branch structure applies to additive elliptic-curve groups. -/
def hostBoundedAdditiveLog {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  walkHostBoundedLog (Multiplicative.ofAdd base)
    (Multiplicative.ofAdd target) upper

theorem host_bounded_additive_log_sound {G : Type*}
    [AddCommGroup G] [DecidableEq G] (base target : G)
    (upper candidate : Nat)
    (found : hostBoundedAdditiveLog base target upper = some candidate) :
    candidate ≤ upper ∧ candidate • base = target := by
  obtain ⟨within, equation⟩ :=
    walk_host_sound (Multiplicative.ofAdd base)
      (Multiplicative.ofAdd target) upper candidate found
  refine ⟨within, ?_⟩
  have additiveEquation := congrArg Multiplicative.toAdd equation
  simpa [toAdd_pow] using additiveEquation

theorem host_bounded_additive_log_recovers_exponent {G : Type*}
    [AddCommGroup G] [DecidableEq G] (base target : G)
    (exponent upper : Nat) (within : exponent ≤ upper)
    (targetValue : target = exponent • base)
    (orderBound : upper < orderOf (Multiplicative.ofAdd base)) :
    hostBoundedAdditiveLog base target upper = some exponent := by
  have multiplicativeTarget :
      Multiplicative.ofAdd target = (Multiplicative.ofAdd base) ^ exponent := by
    rw [targetValue, ofAdd_nsmul]
  exact walk_host_recovers_exponent (Multiplicative.ofAdd base)
    (Multiplicative.ofAdd target) exponent upper within
    multiplicativeTarget orderBound

end Cryptopals.IncrementalBabyTable
