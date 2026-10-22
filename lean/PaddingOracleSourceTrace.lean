import PaddingOracleHostMerge
import PaddingOracleSearchGap

/-!
Algorithmic trace refinement for Steps 2a, 2b, 2c and 3. A band records the
inclusive window actually considered by the source, including empty 2c
windows. The certificate checks every rejected call, first-success stopping,
consecutive quotient windows, interval transitions and query accounting.
-/

namespace Cryptopals.PaddingOracleSourceTrace

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleHistory
open Cryptopals.PaddingOracleSearchGap

structure Band where
  first : Int
  last : Int
  accepted : Option Int
  quotient : Option Int
deriving DecidableEq, Repr

def rejectedEnd (band : Band) : Int :=
  match band.accepted with
  | none => band.last
  | some hit => hit - 1

def bandQueries (band : Band) : Nat :=
  (rejectedEnd band - band.first + 1).toNat + band.accepted.toList.length

def BandValid (message modulus b : Int) (band : Band) : Prop :=
  gapCheck message modulus b band.first (rejectedEnd band) = true ∧
    match band.accepted with
    | none => True
    | some hit => band.first ≤ hit ∧ hit ≤ band.last ∧
        PrefixAccepted (message * hit) modulus b

instance (message modulus b : Int) (band : Band) : Decidable (BandValid message modulus b band) := by
  unfold BandValid PrefixAccepted
  split <;> infer_instance

def BandResponses (accepts : Int → Prop) (band : Band) : Prop :=
  (∀ multiplier, band.first ≤ multiplier → multiplier ≤ rejectedEnd band → ¬ accepts multiplier) ∧
    match band.accepted with
    | none => True
    | some hit => band.first ≤ hit ∧ hit ≤ band.last ∧ accepts hit

theorem band_valid_responses (message modulus b : Int) (band : Band)
    (hMessage : 0 < message) (hModulus : 0 < modulus)
    (hValid : BandValid message modulus b band) :
    BandResponses (fun multiplier => PrefixAccepted (message * multiplier) modulus b) band := by
  exact ⟨gapCheck_sound message modulus b band.first (rejectedEnd band) hMessage hModulus hValid.1,
    hValid.2⟩

/-- Exact Step 2c bounds and quotient increments, ending at the first accepted band. -/
def SingleShape (modulus b : Int) (interval : Interval) (quotient hit : Int) : List Band → Prop
  | [] => False
  | band :: rest =>
      band.quotient = some quotient ∧
      band.first = ceilDiv (2 * b + quotient * modulus) interval.2 ∧
      band.last = (3 * b - 1 + quotient * modulus) / interval.1 ∧
      match band.accepted with
      | none => SingleShape modulus b interval (quotient + 1) hit rest
      | some value => value = hit ∧ rest = []

instance decSingleShape (modulus b : Int) (interval : Interval) (quotient hit : Int) (bands : List Band) :
    Decidable (SingleShape modulus b interval quotient hit bands) :=
  match bands with
  | [] => inferInstanceAs (Decidable False)
  | band :: rest => by
      haveI := decSingleShape modulus b interval (quotient + 1) hit rest
      unfold SingleShape
      split <;> infer_instance

def LinearShape (first hit : Int) (bands : List Band) : Prop :=
  bands = [⟨first, hit, some hit, none⟩]

structure State where
  intervals : List Interval
  previous : Option Int
  queries : Nat
  maximum : Nat
deriving DecidableEq, Repr

structure Step where
  bands : List Band
  multiplier : Int
  after : List Interval
  queries : Nat
deriving DecidableEq, Repr

def SearchShape (modulus b : Int) (state : State) (step : Step) : Prop :=
  match state.previous with
  | none => LinearShape (ceilDiv modulus (3 * b)) step.multiplier step.bands
  | some previous =>
      match state.intervals with
      | [interval] => SingleShape modulus b interval
          (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus) step.multiplier step.bands
      | _ => 1 < state.intervals.length ∧ LinearShape (previous + 1) step.multiplier step.bands

instance (modulus b : Int) (state : State) (step : Step) : Decidable (SearchShape modulus b state step) := by
  unfold SearchShape LinearShape
  split
  · infer_instance
  · split <;> infer_instance

def sourceDone (intervals : List Interval) : Bool :=
  match intervals with
  | [(lower, upper)] => decide (lower = upper)
  | _ => false

def nextState (state : State) (step : Step) : State :=
  ⟨step.after, some step.multiplier, step.queries, max state.maximum step.after.length⟩

def StepValid (message modulus b : Int) (state : State) (step : Step) : Prop :=
  sourceDone state.intervals = false ∧ 0 < step.multiplier ∧
  SearchShape modulus b state step ∧
  step.bands.all (fun band => decide (BandValid message modulus b band)) = true ∧
  PrefixAccepted (message * step.multiplier) modulus b ∧
  step.after = Cryptopals.PaddingOracleHostMerge.refine state.intervals step.multiplier modulus b ∧
  step.queries = state.queries + (step.bands.map bandQueries).sum

instance (message modulus b : Int) (state : State) (step : Step) :
    Decidable (StepValid message modulus b state step) := by
  unfold StepValid PrefixAccepted
  infer_instance

def TraceValid (message modulus b : Int) (final : State) : State → List Step → Prop
  | state, [] => state = final
  | state, step :: rest => StepValid message modulus b state step ∧
      TraceValid message modulus b final (nextState state step) rest

instance decTraceValid (message modulus b : Int) (final state : State) (steps : List Step) :
    Decidable (TraceValid message modulus b final state steps) :=
  match steps with
  | [] => inferInstanceAs (Decidable (state = final))
  | step :: rest => by
      haveI := decTraceValid message modulus b final (nextState state step) rest
      unfold TraceValid
      infer_instance

/-- Source execution semantics: responses for every actual multiplier, not merely
    the successful samples. This does not give the attacker the verifier's message. -/
def SourceExecution (accepts : Int → Prop) (modulus b : Int) (final : State) : State → List Step → Prop
  | state, [] => state = final
  | state, step :: rest =>
      sourceDone state.intervals = false ∧ 0 < step.multiplier ∧
      SearchShape modulus b state step ∧
      (∀ band ∈ step.bands, BandResponses accepts band) ∧ accepts step.multiplier ∧
      step.after = Cryptopals.PaddingOracleHostMerge.refine state.intervals step.multiplier modulus b ∧
      step.queries = state.queries + (step.bands.map bandQueries).sum ∧
      SourceExecution accepts modulus b final (nextState state step) rest

theorem trace_refines_source (message modulus b : Int) (final state : State) (steps : List Step)
    (hMessage : 0 < message) (hModulus : 0 < modulus)
    (hValid : TraceValid message modulus b final state steps) :
    SourceExecution (fun multiplier => PrefixAccepted (message * multiplier) modulus b)
      modulus b final state steps := by
  induction steps generalizing state with
  | nil => exact hValid
  | cons step rest ih =>
      rcases hValid with ⟨⟨hDone, hPositive, hShape, hBands, hHit, hAfter, hQueries⟩, hRest⟩
      refine ⟨hDone, hPositive, hShape, ?_, hHit, hAfter, hQueries, ih _ hRest⟩
      intro band hMember
      exact band_valid_responses message modulus b band hMessage hModulus
        (of_decide_eq_true ((List.all_eq_true.mp hBands) band hMember))

theorem source_execution_transport (first second : Int → Prop) (modulus b : Int)
    (final state : State) (steps : List Step)
    (hSame : ∀ multiplier, first multiplier ↔ second multiplier)
    (hSource : SourceExecution first modulus b final state steps) :
    SourceExecution second modulus b final state steps := by
  induction steps generalizing state with
  | nil => exact hSource
  | cons step rest ih =>
      rcases hSource with ⟨hDone, hPositive, hShape, hBands, hHit, hAfter, hQueries, hRest⟩
      refine ⟨hDone, hPositive, hShape, ?_, (hSame step.multiplier).mp hHit,
        hAfter, hQueries, ih _ hRest⟩
      intro band hMember
      have hBand := hBands band hMember
      refine ⟨?_, ?_⟩
      · intro multiplier hFirst hLast hAccepted
        exact hBand.1 multiplier hFirst hLast ((hSame multiplier).mpr hAccepted)
      · cases hChoice : band.accepted with
        | none => trivial
        | some hit =>
            simp only [BandResponses, hChoice] at hBand
            exact ⟨hBand.2.1, hBand.2.2.1, (hSame hit).mp hBand.2.2.2⟩

theorem source_execution_transport_nonnegative (first second : Int → Prop)
    (modulus b : Int) (final state : State) (steps : List Step)
    (hSame : ∀ multiplier, 0 ≤ multiplier → (first multiplier ↔ second multiplier))
    (hBandStarts : ∀ step ∈ steps, ∀ band ∈ step.bands, 0 ≤ band.first)
    (hSource : SourceExecution first modulus b final state steps) :
    SourceExecution second modulus b final state steps := by
  induction steps generalizing state with
  | nil => exact hSource
  | cons step rest ih =>
      rcases hSource with ⟨hDone, hPositive, hShape, hBands, hHit, hAfter, hQueries, hRest⟩
      refine ⟨hDone, hPositive, hShape, ?_, (hSame step.multiplier (by omega)).mp hHit,
        hAfter, hQueries, ih _ ?_ hRest⟩
      · intro band hMember
        have hStart := hBandStarts step (by simp) band hMember
        have hBand := hBands band hMember
        refine ⟨?_, ?_⟩
        · intro multiplier hFirst hLast hAccepted
          exact hBand.1 multiplier hFirst hLast
            ((hSame multiplier (by omega)).mpr hAccepted)
        · cases hChoice : band.accepted with
          | none => trivial
          | some hit =>
              simp only [BandResponses, hChoice] at hBand
              exact ⟨hBand.2.1, hBand.2.2.1,
                (hSame hit (by omega)).mp hBand.2.2.2⟩
      · intro later hLater band hMember
        exact hBandStarts later (List.mem_cons_of_mem _ hLater) band hMember

theorem source_execution_preserves (message modulus b : Int) (final state : State)
    (steps : List Step) (hMessage : 0 ≤ message) (hModulus : 0 < modulus)
    (hB : 0 < b) (hWidth : 3 * b ≤ modulus)
    (hInside : ContainsAny state.intervals message)
    (hSource : SourceExecution
      (fun multiplier => PrefixAccepted (message * multiplier) modulus b)
      modulus b final state steps) : ContainsAny final.intervals message := by
  induction steps generalizing state with
  | nil => simpa only [SourceExecution] using hSource ▸ hInside
  | cons step rest ih =>
      rcases hSource with ⟨_, hPositive, _, _, hHit, hAfter, _, hRest⟩
      have hNext : ContainsAny step.after message := by
        rw [hAfter, Cryptopals.PaddingOracleHostMerge.refine_exact,
          candidate_after_iff _ _ _ _ _ hPositive hModulus hMessage hB hWidth]
        exact ⟨hInside, hHit⟩
      exact ih (nextState state step) hNext hRest

theorem source_execution_recovers (message value modulus b : Int) (final state : State)
    (steps : List Step) (hMessage : 0 ≤ message) (hModulus : 0 < modulus)
    (hB : 0 < b) (hWidth : 3 * b ≤ modulus)
    (hInside : ContainsAny state.intervals message)
    (hSource : SourceExecution
      (fun multiplier => PrefixAccepted (message * multiplier) modulus b)
      modulus b final state steps)
    (hFinal : final.intervals = [(value, value)]) : message = value := by
  have hRetained := source_execution_preserves message modulus b final state steps
    hMessage hModulus hB hWidth hInside hSource
  rw [hFinal] at hRetained
  obtain ⟨interval, hMember, hIn⟩ := hRetained
  have hEqual : interval = (value, value) := by simpa using hMember
  subst interval
  exact singleton_recovers value message hIn

theorem trace_preserves_plaintext (message modulus b : Int) (final state : State) (steps : List Step)
    (hMessage : 0 ≤ message) (hModulus : 0 < modulus) (hB : 0 < b) (hWidth : 3 * b ≤ modulus)
    (hInside : ContainsAny state.intervals message)
    (hValid : TraceValid message modulus b final state steps) : ContainsAny final.intervals message := by
  induction steps generalizing state with
  | nil => simpa only [TraceValid] using hValid ▸ hInside
  | cons step rest ih =>
      rcases hValid with ⟨⟨_, hPositive, _, _, hHit, hAfter, _⟩, hRest⟩
      have hNext : ContainsAny step.after message := by
        rw [hAfter, Cryptopals.PaddingOracleHostMerge.refine_exact,
          candidate_after_iff _ _ _ _ _ hPositive hModulus hMessage hB hWidth]
        exact ⟨hInside, hHit⟩
      exact ih (nextState state step) hNext hRest

theorem trace_query_accounting (message modulus b : Int) (final state : State) (steps : List Step)
    (hValid : TraceValid message modulus b final state steps) :
    final.queries = state.queries + (steps.map (fun step => (step.bands.map bandQueries).sum)).sum := by
  induction steps generalizing state with
  | nil => simpa only [TraceValid, List.map_nil, List.sum_nil, Nat.add_zero] using
      congrArg State.queries hValid.symm
  | cons step rest ih =>
      have hTail := ih (nextState state step) hValid.2
      have hCurrent := hValid.1.2.2.2.2.2.2
      simp only [nextState] at hTail
      simp only [List.map_cons, List.sum_cons]
      omega

theorem completed_trace_recovers (message value modulus b : Int) (final state : State) (steps : List Step)
    (hMessage : 0 ≤ message) (hModulus : 0 < modulus) (hB : 0 < b) (hWidth : 3 * b ≤ modulus)
    (hInside : ContainsAny state.intervals message)
    (hValid : TraceValid message modulus b final state steps)
    (hFinal : final.intervals = [(value, value)]) : message = value := by
  have hRetained := trace_preserves_plaintext message modulus b final state steps
    hMessage hModulus hB hWidth hInside hValid
  rw [hFinal] at hRetained
  obtain ⟨interval, hMember, hIn⟩ := hRetained
  have hEqual : interval = (value, value) := by simpa using hMember
  subst interval
  exact singleton_recovers value message hIn

end Cryptopals.PaddingOracleSourceTrace
