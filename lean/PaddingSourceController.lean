import PaddingSourceSingle

set_option autoImplicit false

namespace Cryptopals.PaddingSourceController
open PaddingIntervals PaddingOracleSourceTrace PaddingSourceScan PaddingSourceSeek
open PaddingSourceSingle

def linearBands (first : Int) (result : Scan) : List Band :=
  match result.answer with
  | some hit => [⟨first, hit, some hit, none⟩]
  | none => [observedBand first (first + (result.calls : Int) - 1) none result]

def linear (oracle : Int → Bool) (first : Int) (fuel : Nat) : Search :=
  let scanned := scan oracle first (first + (fuel : Int) - 1) fuel
  ⟨scanned.answer, linearBands first scanned, scanned.calls, 0, false⟩

theorem linear_spec (oracle : Int → Bool) (first : Int) (fuel : Nat) :
    (linear oracle first fuel).calls ≤ fuel ∧
    (∀ band ∈ (linear oracle first fuel).bands,
      BandResponses (fun value => oracle value = true) band) ∧
    ((linear oracle first fuel).bands.map bandQueries).sum = (linear oracle first fuel).calls ∧
    (∀ hit, (linear oracle first fuel).answer = some hit →
      LinearShape first hit (linear oracle first fuel).bands ∧ oracle hit = true ∧
        0 < (linear oracle first fuel).calls) := by
  have within := PaddingSourceScan.calls_le oracle first (first + (fuel : Int) - 1) fuel
  refine ⟨within, ?_, ?_, ?_⟩
  · intro band member
    cases found : (scan oracle first (first + (fuel : Int) - 1) fuel).answer with
    | none =>
      have same : band = observedBand first
          (first + ((scan oracle first (first + (fuel : Int) - 1) fuel).calls : Int) - 1)
          none (scan oracle first (first + (fuel : Int) - 1) fuel) := by
        simpa only [linear, linearBands, found, List.mem_singleton] using member
      subst band
      have valid := PaddingSourceScan.band_responses oracle first
        (first + (fuel : Int) - 1) none fuel
      simpa only [observedBand, found] using valid
    | some hit =>
      have same : band = ⟨first, hit, some hit, none⟩ := by
        simpa only [linear, linearBands, found, List.mem_singleton] using member
      subst band
      have valid := PaddingSourceScan.band_responses oracle first
        (first + (fuel : Int) - 1) none fuel
      have detail := PaddingSourceScan.found_properties oracle first
        (first + (fuel : Int) - 1) hit fuel found
      simp only [observedBand, found, BandResponses] at valid
      exact ⟨valid.1, detail.1, Int.le_refl _, detail.2.2.1⟩
  · cases found : (scan oracle first (first + (fuel : Int) - 1) fuel).answer with
    | none =>
      have count := band_query_count oracle first (first + (fuel : Int) - 1) none fuel
      simpa only [linear, linearBands, observedBand, found, List.map_cons,
        List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero] using count
    | some hit =>
      have count := band_query_count oracle first (first + (fuel : Int) - 1) none fuel
      simpa only [linear, linearBands, observedBand, found, List.map_cons,
        List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero, bandQueries, rejectedEnd] using count
  · intro hit found
    change (scan oracle first (first + (fuel : Int) - 1) fuel).answer = some hit at found
    have detail := PaddingSourceScan.found_properties oracle first
      (first + (fuel : Int) - 1) hit fuel found
    refine ⟨?_, detail.2.2.1, ?_⟩
    · simp only [LinearShape, linear, linearBands, found]
    · change 0 < (scan oracle first (first + (fuel : Int) - 1) fuel).calls
      omega

def choose (oracle : Int → Bool) (modulus b : Int) (state : State) (fuel : Nat) : Search :=
  match state.previous with
  | none => linear oracle (ceilDiv modulus (3 * b)) fuel
  | some previous =>
      match state.intervals with
      | [interval] => PaddingSourceSingle.search oracle interval modulus b
          (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus) fuel
      | _ => if 1 < state.intervals.length then linear oracle (previous + 1) fuel
          else ⟨none, [], 0, 0, true⟩

def selectedStep (modulus b : Int) (state : State) (selection : Search) (hit : Int) : Step :=
  ⟨selection.bands, hit, PaddingOracleHostMerge.refine state.intervals hit modulus b,
    state.queries + selection.calls⟩

theorem choose_spec (oracle : Int → Bool) (modulus b : Int) (state : State) (fuel : Nat) :
    (choose oracle modulus b state fuel).calls ≤ fuel ∧
    (∀ band ∈ (choose oracle modulus b state fuel).bands,
      BandResponses (fun value => oracle value = true) band) ∧
    ((choose oracle modulus b state fuel).bands.map bandQueries).sum =
      (choose oracle modulus b state fuel).calls ∧
    (∀ hit, (choose oracle modulus b state fuel).answer = some hit →
      SearchShape modulus b state (selectedStep modulus b state
        (choose oracle modulus b state fuel) hit) ∧ oracle hit = true ∧
        0 < (choose oracle modulus b state fuel).calls) := by
  cases previous : state.previous with
  | none =>
    have spec := linear_spec oracle (ceilDiv modulus (3 * b)) fuel
    simpa only [choose, previous, SearchShape, selectedStep] using spec
  | some value =>
    cases intervals : state.intervals with
    | nil =>
      simp only [choose, previous, intervals, List.length_nil, Nat.not_lt_zero,
        ite_false, List.map_nil, List.sum_nil, List.not_mem_nil, false_implies,
        forall_const, reduceCtorEq, Nat.zero_le, and_self]
      exact ⟨trivial, fun _ => trivial, trivial⟩
    | cons interval rest =>
      cases rest with
      | nil =>
        have spec := PaddingSourceSingle.search_spec oracle interval modulus b
          (ceilDiv (2 * (interval.2 * value - 2 * b)) modulus) fuel
        simpa only [PaddingSourceSingle.Spec, choose, previous, intervals, SearchShape, selectedStep] using spec
      | cons second tail =>
        have many : 1 < state.intervals.length := by simp [intervals]
        have spec := linear_spec oracle (value + 1) fuel
        simp only [choose, previous, intervals, List.length_cons, ite_eq_left (by omega :
          1 < tail.length + 1 + 1)]
        refine ⟨spec.1, spec.2.1, spec.2.2.1, ?_⟩
        intro hit found
        have detail := spec.2.2.2 hit found
        exact ⟨by simpa only [SearchShape, previous, intervals, selectedStep] using
          And.intro many detail.1, detail.2⟩

def readout : List Interval → Option Int
  | [(lower, upper)] => if lower = upper then some lower else none
  | _ => none

theorem readout_some (intervals : List Interval) (value : Int)
    (found : readout intervals = some value) : intervals = [(value, value)] := by
  cases intervals with
  | nil => cases found
  | cons interval rest =>
    cases rest with
    | cons second tail => cases found
    | nil =>
      obtain ⟨lower, upper⟩ := interval
      by_cases equal : lower = upper
      · simp only [readout, equal, ite_true, Option.some.injEq] at found
        subst upper
        subst value
        rfl
      · simp only [readout, equal, ite_false, reduceCtorEq] at found

theorem readout_none (intervals : List Interval) (absent : readout intervals = none) :
    sourceDone intervals = false := by
  cases intervals with
  | nil => rfl
  | cons interval rest =>
    cases rest with
    | cons second tail => rfl
    | nil =>
      obtain ⟨lower, upper⟩ := interval
      by_cases equal : lower = upper
      · simp only [readout, equal, ite_true, reduceCtorEq] at absent
      · simp only [sourceDone, equal, decide_false]

structure Report where
  state : State
  steps : List Step
  pendingBands : List Band
  pendingCalls : Nat
  calls : Nat
  windows : Nat
  answer : Option Int
  geometryExhausted : Bool
  invalidHit : Bool
deriving DecidableEq, Repr

def stopped (state : State) (selection : Search) (invalid : Bool) : Report :=
  ⟨state, [], selection.bands, selection.calls, selection.calls,
    selection.windows, none, selection.geometryExhausted, invalid⟩

/-- All branches use a shared remaining query budget. Only the public interval
    state and Boolean observations choose the next query or returned value. -/
def run (oracle : Int → Bool) (modulus b : Int) (state : State) (fuel : Nat) : Report :=
  match readout state.intervals with
  | some value => ⟨state, [], [], 0, 0, 0, some value, false, false⟩
  | none =>
      match fuel with
      | 0 => ⟨state, [], [], 0, 0, 0, none, false, false⟩
      | budget + 1 =>
          let selection := choose oracle modulus b state (budget + 1)
          match selection.answer with
          | none => stopped state selection false
          | some hit =>
              if _positive : 0 < hit then
                if _progress : 0 < selection.calls then
                  let step := selectedStep modulus b state selection hit
                  let later := run oracle modulus b (nextState state step)
                    (budget + 1 - selection.calls)
                  {later with
                    steps := step :: later.steps
                    calls := selection.calls + later.calls
                    windows := selection.windows + later.windows}
                else stopped state selection true
              else stopped state selection true
termination_by fuel
decreasing_by
  dsimp [selection] at _progress
  omega

def RunSpec (oracle : Int → Bool) (modulus b : Int) (state : State)
    (fuel : Nat) (result : Report) : Prop :=
  SourceExecution (fun value => oracle value = true) modulus b result.state state result.steps ∧
  result.calls ≤ fuel ∧
  (∀ band ∈ result.pendingBands, BandResponses (fun value => oracle value = true) band) ∧
  (result.pendingBands.map bandQueries).sum = result.pendingCalls ∧
  result.state.queries + result.pendingCalls = state.queries + result.calls ∧
  (∀ value, result.answer = some value → result.state.intervals = [(value, value)])

theorem stopped_spec (oracle : Int → Bool) (modulus b : Int) (state : State)
    (fuel : Nat) (invalid : Bool) :
    RunSpec oracle modulus b state fuel
      (stopped state (choose oracle modulus b state fuel) invalid) := by
  have selected := choose_spec oracle modulus b state fuel
  exact ⟨rfl, selected.1, selected.2.1, selected.2.2.1, rfl,
    by intro value found; cases found⟩

theorem run_spec (oracle : Int → Bool) (modulus b : Int) (state : State) (fuel : Nat) :
    RunSpec oracle modulus b state fuel (run oracle modulus b state fuel) := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
      rw [run.eq_def, read]
      refine ⟨rfl, by change 0 ≤ fuel; omega, ?_, rfl, by simp, ?_⟩
      · intro band member
        cases member
      · intro returned found
        have same : value = returned := Option.some.inj found
        subst returned
        exact readout_some state.intervals value read
    | none =>
      cases fuel with
      | zero =>
        rw [run.eq_def, read]
        refine ⟨rfl, Nat.le_refl _, ?_, rfl, by simp, ?_⟩
        · intro band member
          cases member
        · intro value found
          cases found
      | succ budget =>
        have selected := choose_spec oracle modulus b state (budget + 1)
        cases observed : (choose oracle modulus b state (budget + 1)).answer with
        | none =>
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          exact stopped_spec oracle modulus b state (budget + 1) false
        | some hit =>
          have hitDetail := selected.2.2.2 hit observed
          by_cases positive : 0 < hit
          · have later := ih
              (budget + 1 - (choose oracle modulus b state (budget + 1)).calls) (by omega)
              (nextState state (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit))
            rw [run.eq_def, read]
            dsimp only
            rw [observed]
            dsimp only
            rw [dite_eq_left positive, dite_eq_left hitDetail.2.2]
            refine ⟨?_, ?_, later.2.2.1, later.2.2.2.1, ?_, later.2.2.2.2.2⟩
            · exact ⟨readout_none state.intervals read, positive, hitDetail.1,
                selected.2.1, hitDetail.2.1, rfl,
                by simp only [selectedStep, selected.2.2.1], later.1⟩
            · have count := later.2.1
              change (choose oracle modulus b state (budget + 1)).calls + _ ≤ budget + 1
              omega
            · simpa only [nextState, selectedStep, Nat.add_assoc] using later.2.2.2.2.1
          · rw [run.eq_def, read]
            dsimp only
            rw [observed]
            dsimp only
            rw [dite_eq_right positive]
            exact stopped_spec oracle modulus b state (budget + 1) true

theorem run_recovers (oracle : Int → Bool) (message value modulus b : Int)
    (state : State) (fuel : Nat) (messageNonnegative : 0 ≤ message)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (inside : PaddingOracleHistory.ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (found : (run oracle modulus b state fuel).answer = some value) : message = value := by
  have spec := run_spec oracle modulus b state fuel
  have execution := source_execution_transport (fun multiplier => oracle multiplier = true)
    (fun multiplier => PrefixAccepted (message * multiplier) modulus b) modulus b
    (run oracle modulus b state fuel).state state (run oracle modulus b state fuel).steps
    honest spec.1
  exact source_execution_recovers message value modulus b _ state _
    messageNonnegative positiveModulus positiveB width inside execution
    (spec.2.2.2.2.2 value found)

theorem run_wrong_or_none_iff (oracle : Int → Bool) (message modulus b : Int)
    (state : State) (fuel : Nat) (messageNonnegative : 0 ≤ message)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (inside : PaddingOracleHistory.ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    (run oracle modulus b state fuel).answer ≠ some message ↔
      (run oracle modulus b state fuel).answer = none := by
  cases result : (run oracle modulus b state fuel).answer with
  | none => simp
  | some value =>
    have equal := run_recovers oracle message value modulus b state fuel
      messageNonnegative positiveModulus positiveB width inside honest result
    subst value
    simp

def initialState (b : Int) (queries : Nat) : State :=
  ⟨[(2 * b, 3 * b - 1)], none, queries, 1⟩

/-- The original conforming-input entry probes multiplier one itself.
    A nonconforming input returns none for the later blinding adapter. -/
def enter (oracle : Int → Bool) (modulus b : Int) : Nat → Report
  | 0 => ⟨initialState b 0, [], [], 0, 0, 0, none, false, false⟩
  | budget + 1 =>
      if oracle 1 then
        let result := run oracle modulus b (initialState b 1) budget
        {result with calls := result.calls + 1}
      else ⟨initialState b 0, [], [⟨1, 1, none, none⟩], 1, 1, 0, none, false, false⟩

theorem entry_accounting (oracle : Int → Bool) (modulus b : Int) (fuel : Nat) :
    (enter oracle modulus b fuel).calls ≤ fuel ∧
    (∀ band ∈ (enter oracle modulus b fuel).pendingBands,
      BandResponses (fun value => oracle value = true) band) ∧
    ((enter oracle modulus b fuel).pendingBands.map bandQueries).sum =
      (enter oracle modulus b fuel).pendingCalls ∧
    (enter oracle modulus b fuel).state.queries +
      (enter oracle modulus b fuel).pendingCalls = (enter oracle modulus b fuel).calls := by
  cases fuel with
  | zero =>
    refine ⟨Nat.le_refl _, ?_, rfl, rfl⟩
    intro band member
    cases member
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have spec := run_spec oracle modulus b (initialState b 1) budget
      rw [enter, ite_eq_left accepted]
      refine ⟨by have count := spec.2.1; change _ + 1 ≤ budget + 1; omega,
        spec.2.2.1, spec.2.2.2.1, ?_⟩
      simpa only [initialState, Nat.add_comm 1] using spec.2.2.2.2.1
    · have rejected : oracle 1 = false := by cases result : oracle 1 <;> simp_all
      rw [enter, ite_eq_right accepted]
      refine ⟨by change 1 ≤ budget + 1; omega, ?_, rfl, rfl⟩
      intro band member
      have same : band = ⟨1, 1, none, none⟩ := by simpa using member
      subst band
      refine ⟨?_, trivial⟩
      intro value lower upper acceptedValue
      have equal : value = 1 := by change 1 ≤ value at lower; change value ≤ 1 at upper; omega
      subst value
      rw [rejected] at acceptedValue
      contradiction

theorem entry_execution (oracle : Int → Bool) (modulus b : Int) (budget : Nat)
    (accepted : oracle 1 = true) :
    SourceExecution (fun value => oracle value = true) modulus b
      (enter oracle modulus b (budget + 1)).state (initialState b 1)
      (enter oracle modulus b (budget + 1)).steps := by
  simpa only [enter, accepted, ite_true] using
    (run_spec oracle modulus b (initialState b 1) budget).1

theorem entry_recovers (oracle : Int → Bool) (message value modulus b : Int) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (found : (enter oracle modulus b fuel).answer = some value) : message = value := by
  cases fuel with
  | zero => cases found
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have leadingAccepted : PrefixAccepted message modulus b := by
        simpa only [Int.mul_one] using (honest 1).mp accepted
      have inside := (prefix_interval message modulus b canonical).mp leadingAccepted
      have contained : PaddingOracleHistory.ContainsAny (initialState b 1).intervals message :=
        ⟨(2 * b, 3 * b - 1), by simp [initialState], inside⟩
      rw [enter, ite_eq_left accepted] at found
      exact run_recovers oracle message value modulus b (initialState b 1) budget
        canonical.1 positiveModulus positiveB width contained honest found
    · simp only [enter, accepted, ite_false, reduceCtorEq] at found

theorem entry_wrong_or_none_iff (oracle : Int → Bool) (message modulus b : Int) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    (enter oracle modulus b fuel).answer ≠ some message ↔
      (enter oracle modulus b fuel).answer = none := by
  cases result : (enter oracle modulus b fuel).answer with
  | none => simp
  | some value =>
    have equal := entry_recovers oracle message value modulus b fuel
      canonical positiveModulus positiveB width honest result
    subst value
    simp

def IntervalDomain (b : Int) (intervals : List Interval) : Prop :=
  ∀ interval ∈ intervals, 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b

def StateDomain (b : Int) (state : State) : Prop :=
  IntervalDomain b state.intervals ∧ ∀ previous, state.previous = some previous → 0 < previous

theorem raw_refine_domain (b modulus multiplier : Int) (intervals : List Interval)
    (domain : IntervalDomain b intervals) :
    IntervalDomain b (PaddingOracleHostRefine.rawRefine intervals multiplier modulus b) := by
  intro proposal member
  obtain ⟨interval, original, localMember⟩ := List.mem_flatMap.mp member
  obtain ⟨quotient, _, retained⟩ := List.mem_filterMap.mp localMember
  have old := domain interval original
  unfold PaddingOracleHostRefine.retainProposal at retained
  dsimp only at retained
  split at retained
  · rename_i nonempty
    have same := Option.some.inj retained
    subst proposal
    refine ⟨?_, nonempty, ?_⟩
    · exact Int.le_trans old.1 (Int.le_max_left _ _)
    · exact Int.lt_of_le_of_lt (Int.min_le_left _ _) old.2.2
  · cases retained

theorem merge_step_domain (b : Int) (reversed : List Interval) (next : Interval)
    (domain : IntervalDomain b reversed)
    (fresh : 2 * b ≤ next.1 ∧ next.1 ≤ next.2 ∧ next.2 < 3 * b) :
    IntervalDomain b (PaddingOracleHostMerge.mergeStep reversed next) := by
  intro interval member
  cases reversed with
  | nil =>
    have same : interval = next := by simpa only [PaddingOracleHostMerge.mergeStep,
      List.mem_singleton] using member
    subst interval
    exact fresh
  | cons previous done =>
    have old := domain previous (by simp)
    by_cases touches : next.1 ≤ previous.2 + 1
    · simp only [PaddingOracleHostMerge.mergeStep, touches, ite_true, List.mem_cons] at member
      rcases member with same | tail
      · subst interval
        simp only [Int.max_def]
        split <;> omega
      · exact domain interval (List.mem_cons_of_mem _ tail)
    · simp only [PaddingOracleHostMerge.mergeStep, touches, ite_false, List.mem_cons] at member
      rcases member with same | same | tail
      · subst interval; exact fresh
      · subst interval; exact old
      · exact domain interval (List.mem_cons_of_mem _ tail)

theorem merge_fold_domain (b : Int) (pending reversed : List Interval)
    (remaining : IntervalDomain b pending) (completed : IntervalDomain b reversed) :
    IntervalDomain b (pending.foldl PaddingOracleHostMerge.mergeStep reversed) := by
  induction pending generalizing reversed with
  | nil => exact completed
  | cons next rest ih =>
    exact ih (PaddingOracleHostMerge.mergeStep reversed next)
      (by intro interval member; exact remaining interval (List.mem_cons_of_mem _ member))
      (merge_step_domain b reversed next completed (remaining next (by simp)))

theorem refine_domain (b modulus multiplier : Int) (intervals : List Interval)
    (domain : IntervalDomain b intervals) :
    IntervalDomain b (PaddingOracleHostMerge.refine intervals multiplier modulus b) := by
  have raw := raw_refine_domain b modulus multiplier intervals domain
  have sorted : IntervalDomain b
      (PaddingOracleHostMerge.sortIntervals
        (PaddingOracleHostRefine.rawRefine intervals multiplier modulus b)) := by
    intro interval member
    exact raw interval ((PaddingOracleHostMerge.sortIntervals_mem _ _).mp member)
  have folded := merge_fold_domain b _ [] sorted (by intro interval member; cases member)
  intro interval member
  exact folded interval (by simpa only [PaddingOracleHostMerge.refine,
    PaddingOracleHostMerge.mergeSorted, List.mem_reverse] using member)

theorem ceil_nonnegative (numerator denominator : Int) (nonnegative : 0 ≤ numerator)
    (positive : 0 < denominator) : 0 ≤ ceilDiv numerator denominator := by
  by_cases nonnegativeCeiling : 0 ≤ ceilDiv numerator denominator
  · exact nonnegativeCeiling
  have bound := (ceiling_division numerator denominator (-1) positive).mp (by omega)
  omega

theorem ceil_positive (numerator denominator : Int) (positiveNumerator : 0 < numerator)
    (positiveDenominator : 0 < denominator) : 0 < ceilDiv numerator denominator := by
  by_cases positiveCeiling : 0 < ceilDiv numerator denominator
  · exact positiveCeiling
  have bound := (ceiling_division numerator denominator 0 positiveDenominator).mp (by omega)
  omega

theorem initial_quotient_nonnegative (interval : Interval) (previous modulus b : Int)
    (positiveModulus : 0 < modulus) (_positiveB : 0 < b) (positivePrevious : 0 < previous)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b) :
    0 ≤ ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus := by
  have product := Int.mul_le_mul_of_nonneg_left
    (show 1 ≤ previous by omega) (show 0 ≤ interval.2 by omega)
  simp only [Int.mul_one] at product
  exact ceil_nonnegative _ _ (by omega) positiveModulus

theorem single_shape_positive (oracle : Int → Bool) (interval : Interval)
    (modulus b quotient hit : Int) (bands : List Band)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus) (upperPositive : 0 < interval.2)
    (nonnegativeQuotient : 0 ≤ quotient)
    (shape : SingleShape modulus b interval quotient hit bands)
    (responses : ∀ band ∈ bands, BandResponses (fun value => oracle value = true) band) :
    0 < hit := by
  induction bands generalizing quotient with
  | nil => exact False.elim shape
  | cons band rest ih =>
    have current := responses band (by simp)
    have later : ∀ value ∈ rest, BandResponses (fun value => oracle value = true) value :=
      fun value member => responses value (List.mem_cons_of_mem _ member)
    cases accepted : band.accepted with
    | none =>
      have tail := shape.2.2.2
      rw [accepted] at tail
      exact ih (quotient + 1) (by omega) tail later
    | some value =>
      have finish := shape.2.2.2
      rw [accepted] at finish
      have details := current.2
      rw [accepted] at details
      have product := Int.mul_nonneg nonnegativeQuotient (show 0 ≤ modulus by omega)
      have positive := ceil_positive (2 * b + quotient * modulus) interval.2 (by omega) upperPositive
      have lower := shape.2.1
      have bound := details.1
      omega

theorem choice_positive (oracle : Int → Bool) (modulus b : Int) (state : State) (fuel : Nat)
    (hit : Int) (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state)
    (found : (choose oracle modulus b state fuel).answer = some hit) : 0 < hit := by
  have selected := choose_spec oracle modulus b state fuel
  have shape := (selected.2.2.2 hit found).1
  cases previous : state.previous with
  | none =>
    have firstPositive := ceil_positive modulus (3 * b) positiveModulus (by omega)
    have linearShape : (choose oracle modulus b state fuel).bands =
        [⟨ceilDiv modulus (3 * b), hit, some hit, none⟩] := by
      simpa only [SearchShape, previous, LinearShape, selectedStep] using shape
    have response := selected.2.1 ⟨ceilDiv modulus (3 * b), hit, some hit, none⟩
      (by rw [linearShape]; exact List.mem_singleton_self _)
    have lower := response.2.1
    change ceilDiv modulus (3 * b) ≤ hit at lower
    omega
  | some value =>
    have priorPositive := domain.2 value previous
    cases intervals : state.intervals with
    | nil =>
      have detail := shape
      simp only [SearchShape, previous, intervals] at detail
      have impossible : 1 < state.intervals.length := by
        simpa only [intervals] using detail.1
      simp only [intervals, List.length_nil] at impossible
      omega
    | cons interval rest =>
      cases rest with
      | nil =>
        have inside := domain.1 interval (by simp [intervals])
        have nonnegative := initial_quotient_nonnegative interval value modulus b
          positiveModulus positiveB priorPositive inside
        apply single_shape_positive oracle interval modulus b _ hit _ positiveB positiveModulus
          (by omega) nonnegative
        · simpa only [SearchShape, previous, intervals, selectedStep] using shape
        · exact selected.2.1
      | cons second tail =>
        have linearShape : (choose oracle modulus b state fuel).bands =
            [⟨value + 1, hit, some hit, none⟩] := by
          have detail := shape
          simp only [SearchShape, previous, intervals, selectedStep, LinearShape] at detail
          exact detail.2
        have response := selected.2.1 ⟨value + 1, hit, some hit, none⟩
          (by rw [linearShape]; exact List.mem_singleton_self _)
        have lower := response.2.1
        change value + 1 ≤ hit at lower
        omega

theorem choice_geometry (oracle : Int → Bool) (modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus) (domain : StateDomain b state)
    (nonempty : 0 < state.intervals.length) :
    (choose oracle modulus b state fuel).geometryExhausted = false ∧
      (choose oracle modulus b state fuel).windows ≤
        (3 * b).toNat * (choose oracle modulus b state fuel).calls := by
  cases previous : state.previous with
  | none => simp only [choose, previous, linear]; exact ⟨trivial, Nat.zero_le _⟩
  | some value =>
    cases intervals : state.intervals with
    | nil => simp only [intervals, List.length_nil] at nonempty; omega
    | cons interval rest =>
      cases rest with
      | nil =>
        have inside := domain.1 interval (by simp [intervals])
        have nonnegative := initial_quotient_nonnegative interval value modulus b
          positiveModulus positiveB (domain.2 value previous) inside
        simpa only [choose, previous, intervals] using
          geometry_complete oracle interval modulus b _ fuel positiveB positiveModulus nonnegative inside
      | cons second tail =>
        have many : 1 < state.intervals.length := by simp [intervals]
        simp only [choose, previous, intervals, List.length_cons,
          ite_eq_left (by omega : 1 < tail.length + 1 + 1), linear]
        exact ⟨trivial, Nat.zero_le _⟩

theorem selected_step_domain (modulus b : Int) (state : State) (selection : Search) (hit : Int)
    (domain : StateDomain b state) (positive : 0 < hit) :
    StateDomain b (nextState state (selectedStep modulus b state selection hit)) := by
  refine ⟨refine_domain b modulus hit state.intervals domain.1, ?_⟩
  intro previous equal
  change some hit = some previous at equal
  have same := Option.some.inj equal
  omega

theorem initial_state_domain (b : Int) (queries : Nat) (positiveB : 0 < b) :
    StateDomain b (initialState b queries) := by
  refine ⟨?_, ?_⟩
  · intro interval member
    have same : interval = (2 * b, 3 * b - 1) := by simpa only [initialState,
      List.mem_singleton] using member
    subst interval
    exact ⟨Int.le_refl _, by omega, by omega⟩
  · intro previous impossible
    cases impossible

theorem containing_nonempty (intervals : List Interval) (message : Int)
    (inside : PaddingOracleHistory.ContainsAny intervals message) : 0 < intervals.length := by
  obtain ⟨interval, member, _⟩ := inside
  cases intervals with
  | nil => cases member
  | cons head tail => simp only [List.length_cons]; omega

theorem run_geometry (oracle : Int → Bool) (message modulus b : Int) (state : State) (fuel : Nat)
    (messageNonnegative : 0 ≤ message) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (domain : StateDomain b state)
    (inside : PaddingOracleHistory.ContainsAny state.intervals message) :
    (run oracle modulus b state fuel).geometryExhausted = false ∧
    (run oracle modulus b state fuel).invalidHit = false ∧
    (run oracle modulus b state fuel).windows ≤
      (3 * b).toNat * (run oracle modulus b state fuel).calls := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
      rw [run.eq_def, read]
      exact ⟨rfl, rfl, by simp⟩
    | none =>
      cases fuel with
      | zero =>
        rw [run.eq_def, read]
        exact ⟨rfl, rfl, by simp⟩
      | succ budget =>
        have selected := choose_spec oracle modulus b state (budget + 1)
        have geometry := choice_geometry oracle modulus b state (budget + 1)
          positiveB positiveModulus domain (containing_nonempty state.intervals message inside)
        cases observed : (choose oracle modulus b state (budget + 1)).answer with
        | none =>
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          exact ⟨geometry.1, rfl, geometry.2⟩
        | some hit =>
          have positive := choice_positive oracle modulus b state (budget + 1) hit
            positiveB positiveModulus domain observed
          have detail := selected.2.2.2 hit observed
          have nextDomain := selected_step_domain modulus b state
            (choose oracle modulus b state (budget + 1)) hit domain positive
          have nextInside : PaddingOracleHistory.ContainsAny
              (nextState state (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit)).intervals message := by
            change PaddingOracleHistory.ContainsAny
              (PaddingOracleHostMerge.refine state.intervals hit modulus b) message
            rw [PaddingOracleHostMerge.refine_exact,
              PaddingOracleHistory.candidate_after_iff _ _ _ _ _ positive positiveModulus
                messageNonnegative positiveB width]
            exact ⟨inside, (honest hit).mp detail.2.1⟩
          have later := ih (budget + 1 - (choose oracle modulus b state (budget + 1)).calls)
            (by omega) (nextState state (selectedStep modulus b state
              (choose oracle modulus b state (budget + 1)) hit)) nextDomain nextInside
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          dsimp only
          rw [dite_eq_left positive, dite_eq_left detail.2.2]
          refine ⟨later.1, later.2.1, ?_⟩
          change (choose oracle modulus b state (budget + 1)).windows + _ ≤
            (3 * b).toNat * ((choose oracle modulus b state (budget + 1)).calls + _)
          simpa only [Nat.mul_add] using Nat.add_le_add geometry.2 later.2.2

theorem entry_geometry (oracle : Int → Bool) (message modulus b : Int) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    (enter oracle modulus b fuel).geometryExhausted = false ∧
    (enter oracle modulus b fuel).invalidHit = false ∧
    (enter oracle modulus b fuel).windows ≤
      (3 * b).toNat * (enter oracle modulus b fuel).calls := by
  cases fuel with
  | zero => exact ⟨rfl, rfl, by simp [enter]⟩
  | succ budget =>
    by_cases accepted : oracle 1 = true
    · have leadingAccepted : PrefixAccepted message modulus b := by
        simpa only [Int.mul_one] using (honest 1).mp accepted
      have inside := (prefix_interval message modulus b canonical).mp leadingAccepted
      have contained : PaddingOracleHistory.ContainsAny (initialState b 1).intervals message :=
        ⟨(2 * b, 3 * b - 1), by simp [initialState], inside⟩
      have geometry := run_geometry oracle message modulus b (initialState b 1) budget
        canonical.1 positiveModulus positiveB width honest (initial_state_domain b 1 positiveB) contained
      rw [enter, ite_eq_left accepted]
      refine ⟨geometry.1, geometry.2.1, ?_⟩
      exact Nat.le_trans geometry.2.2 (Nat.mul_le_mul_left (3 * b).toNat (Nat.le_succ _))
    · rw [enter, ite_eq_right accepted]
      exact ⟨rfl, rfl, Nat.zero_le _⟩

theorem linear_absent_exhausts (oracle : Int → Bool) (first : Int) (fuel : Nat)
    (absent : (linear oracle first fuel).answer = none) :
    (linear oracle first fuel).calls = fuel := by
  have detail := PaddingSourceScan.absent_properties oracle first (first + (fuel : Int) - 1) fuel absent
  change (scan oracle first (first + (fuel : Int) - 1) fuel).calls = fuel
  have width : (first + (fuel : Int) - 1 - first + 1).toNat = fuel := by omega
  simpa only [width, Nat.min_self] using detail.1

theorem choice_absent_or_geometry (oracle : Int → Bool) (modulus b : Int) (state : State)
    (fuel : Nat) (absent : (choose oracle modulus b state fuel).answer = none) :
    (choose oracle modulus b state fuel).calls = fuel ∨
      (choose oracle modulus b state fuel).geometryExhausted = true := by
  cases previous : state.previous with
  | none =>
    simp only [choose, previous] at absent ⊢
    exact Or.inl (linear_absent_exhausts oracle _ fuel absent)
  | some value =>
    cases intervals : state.intervals with
    | nil => simp only [choose, previous, intervals, List.length_nil, ite_eq_right (by omega : ¬1 < 0)]; exact Or.inr trivial
    | cons interval rest =>
      cases rest with
      | nil =>
        simp only [choose, previous, intervals] at absent ⊢
        exact absent_or_geometry oracle interval modulus b _ fuel absent
      | cons second tail =>
        simp only [choose, previous, intervals, List.length_cons,
          ite_eq_left (by omega : 1 < tail.length + 1 + 1)] at absent ⊢
        exact Or.inl (linear_absent_exhausts oracle _ fuel absent)

theorem run_absent_exhausts (oracle : Int → Bool) (message modulus b : Int)
    (state : State) (fuel : Nat) (messageNonnegative : 0 ≤ message)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (domain : StateDomain b state)
    (inside : PaddingOracleHistory.ContainsAny state.intervals message)
    (absent : (run oracle modulus b state fuel).answer = none) :
    (run oracle modulus b state fuel).calls = fuel := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value => simp only [run.eq_def, read, reduceCtorEq] at absent
    | none =>
      cases fuel with
      | zero => rw [run.eq_def, read]
      | succ budget =>
        have selected := choose_spec oracle modulus b state (budget + 1)
        have geometry := choice_geometry oracle modulus b state (budget + 1)
          positiveB positiveModulus domain (containing_nonempty state.intervals message inside)
        cases observed : (choose oracle modulus b state (budget + 1)).answer with
        | none =>
          have exhausted := choice_absent_or_geometry oracle modulus b state (budget + 1) observed
          have count : (choose oracle modulus b state (budget + 1)).calls = budget + 1 := by
            rcases exhausted with count | failed
            · exact count
            · rw [geometry.1] at failed
              contradiction
          rw [run.eq_def, read]
          dsimp only
          rw [observed]
          exact count
        | some hit =>
          have positive := choice_positive oracle modulus b state (budget + 1) hit
            positiveB positiveModulus domain observed
          have detail := selected.2.2.2 hit observed
          have nextDomain := selected_step_domain modulus b state
            (choose oracle modulus b state (budget + 1)) hit domain positive
          have nextInside : PaddingOracleHistory.ContainsAny
              (nextState state (selectedStep modulus b state
                (choose oracle modulus b state (budget + 1)) hit)).intervals message := by
            change PaddingOracleHistory.ContainsAny
              (PaddingOracleHostMerge.refine state.intervals hit modulus b) message
            rw [PaddingOracleHostMerge.refine_exact,
              PaddingOracleHistory.candidate_after_iff _ _ _ _ _ positive positiveModulus
                messageNonnegative positiveB width]
            exact ⟨inside, (honest hit).mp detail.2.1⟩
          rw [run.eq_def, read] at absent ⊢
          dsimp only at absent ⊢
          rw [observed] at absent ⊢
          dsimp only at absent ⊢
          rw [dite_eq_left positive, dite_eq_left detail.2.2] at absent ⊢
          have later := ih (budget + 1 - (choose oracle modulus b state (budget + 1)).calls)
            (by omega) (nextState state (selectedStep modulus b state
              (choose oracle modulus b state (budget + 1)) hit)) nextDomain nextInside absent
          change (choose oracle modulus b state (budget + 1)).calls + _ = budget + 1
          have within := selected.1
          omega

theorem entry_absent_exhausts (oracle : Int → Bool) (message modulus b : Int) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (conforming : oracle 1 = true)
    (absent : (enter oracle modulus b fuel).answer = none) :
    (enter oracle modulus b fuel).calls = fuel := by
  cases fuel with
  | zero => rfl
  | succ budget =>
    have leadingAccepted : PrefixAccepted message modulus b := by
      simpa only [Int.mul_one] using (honest 1).mp conforming
    have inside := (prefix_interval message modulus b canonical).mp leadingAccepted
    have contained : PaddingOracleHistory.ContainsAny (initialState b 1).intervals message :=
      ⟨(2 * b, 3 * b - 1), by simp [initialState], inside⟩
    rw [enter, ite_eq_left conforming] at absent ⊢
    have exhausted := run_absent_exhausts oracle message modulus b (initialState b 1) budget
      canonical.1 positiveModulus positiveB width honest (initial_state_domain b 1 positiveB) contained absent
    change (run oracle modulus b (initialState b 1) budget).calls + 1 = budget + 1
    omega

end Cryptopals.PaddingSourceController
