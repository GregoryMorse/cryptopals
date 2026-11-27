import GCM64HostEffectBasis64

set_option autoImplicit false

/-! A finite-source mathematical model of the hosts' delta cache. The
cache can be cleared at any miss, so the proof includes the concrete
256-entry eviction policy without depending on its threshold. -/
namespace Cryptopals.GCM64MemoizedEffect64

open GCM64HostEffectBasis64 GCM64OracleObservationJoin64
open GCM64PackedGrayWindow

abbrev Cache := BitVec 2176 → Option (BitVec 32)

def CorrectCache (actual : GF128Bit.Word) (cache : Cache) : Prop :=
  ∀ delta value, cache delta = some value →
    value = packedRows (visibleRows actual) delta

def chosenDelta (cache : Cache) (fresh : BitVec 2176 → BitVec 32)
    (delta : BitVec 2176) : BitVec 32 :=
  (cache delta).getD (fresh delta)

theorem chosen_delta_correct (actual : GF128Bit.Word) (cache : Cache)
    (correct : CorrectCache actual cache)
    (fresh : BitVec 2176 → BitVec 32)
    (freshCorrect : ∀ delta, fresh delta =
      packedRows (visibleRows actual) delta)
    (delta : BitVec 2176) :
    chosenDelta cache fresh delta =
      packedRows (visibleRows actual) delta := by
  cases lookup : cache delta with
  | none => simp [chosenDelta, lookup, freshCorrect]
  | some value =>
      simpa [chosenDelta, lookup] using correct delta value lookup

def insertOrClear (cache : Cache) (delta : BitVec 2176)
    (effect : BitVec 32) (clear : Bool) : Cache :=
  fun key =>
    if key = delta then some effect
    else if clear then none else cache key

theorem insert_or_clear_correct (actual : GF128Bit.Word) (cache : Cache)
    (correct : CorrectCache actual cache) (delta : BitVec 2176)
    (effect : BitVec 32)
    (effectCorrect : effect = packedRows (visibleRows actual) delta)
    (clear : Bool) :
    CorrectCache actual (insertOrClear cache delta effect clear) := by
  intro key value member
  by_cases same : key = delta
  · subst key
    simp only [insertOrClear, ↓reduceIte, Option.some.injEq] at member
    subst value
    exact effectCorrect
  · simp only [insertOrClear, same, ↓reduceIte] at member
    cases clear
    · exact correct key value member
    · simp at member

structure State where
  previous : BitVec 2176
  effect : BitVec 32
  cache : Cache

def CorrectState (actual : GF128Bit.Word) (state : State) : Prop :=
  state.effect = packedRows (visibleRows actual) state.previous ∧
    CorrectCache actual state.cache

def initial : State :=
  ⟨0, 0, fun _ => none⟩

theorem initial_correct (actual : GF128Bit.Word) :
    CorrectState actual initial := by
  constructor
  · exact (packedRows_zero (visibleRows actual)).symm
  · intro delta value member
    simp [initial] at member

/-- A hit reuses its certified entry. A miss computes one fresh effect,
optionally clears old entries, and inserts the new correct entry. -/
def step (fresh : BitVec 2176 → BitVec 32) (clear : Bool)
    (state : State) (next : BitVec 2176) : State :=
  let delta := state.previous ^^^ next
  let found := state.cache delta
  let contribution := found.getD (fresh delta)
  let updated := match found with
    | some _ => state.cache
    | none => insertOrClear state.cache delta contribution clear
  ⟨next, state.effect ^^^ contribution, updated⟩

theorem step_correct (actual : GF128Bit.Word)
    (fresh : BitVec 2176 → BitVec 32)
    (freshCorrect : ∀ delta, fresh delta =
      packedRows (visibleRows actual) delta)
    (clear : Bool) (state : State)
    (correct : CorrectState actual state) (next : BitVec 2176) :
    CorrectState actual (step fresh clear state next) := by
  rcases correct with ⟨effectCorrect, cacheCorrect⟩
  let delta := state.previous ^^^ next
  have contributionCorrect := chosen_delta_correct actual state.cache
    cacheCorrect fresh freshCorrect delta
  constructor
  · change state.effect ^^^ chosenDelta state.cache fresh delta =
      packedRows (visibleRows actual) next
    rw [effectCorrect, contributionCorrect]
    rw [← packedRows_xor]
    have cancel : state.previous ^^^ delta = next := by
      dsimp [delta]
      rw [← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]
    rw [cancel]
  · change CorrectCache actual
      (match state.cache delta with
        | some _ => state.cache
        | none => insertOrClear state.cache delta
            (chosenDelta state.cache fresh delta) clear)
    cases found : state.cache delta with
    | some _ => exact cacheCorrect
    | none =>
        exact insert_or_clear_correct actual state.cache cacheCorrect
          delta _ contributionCorrect clear

def pythonFresh (actual : GF128Bit.Word) (delta : BitVec 2176) :
    BitVec 32 :=
  GCM64SelectedEffect.xorSelectedLowbit
    (hostVisibleBasisEffect actual) delta

def csharpFresh (actual : GF128Bit.Word) (delta : BitVec 2176) :
    BitVec 32 :=
  GCM64ShiftScan.shiftScan (hostVisibleBasisEffect actual) delta
    (List.finRange 2176)

theorem python_fresh_correct (actual : GF128Bit.Word) (delta : BitVec 2176) :
    pythonFresh actual delta = packedRows (visibleRows actual) delta :=
  python_delta_effect actual delta

theorem csharp_fresh_correct (actual : GF128Bit.Word) (delta : BitVec 2176) :
    csharpFresh actual delta = packedRows (visibleRows actual) delta :=
  csharp_delta_effect actual delta

/-- The clear flag may be selected by any policy, including the host's
entry-count threshold. Cache hits and misses remain correct at every step. -/
def trace (fresh : BitVec 2176 → BitVec 32)
    (events : List (BitVec 2176 × Bool)) : State :=
  events.foldl (fun state event => step fresh event.2 state event.1) initial

theorem trace_correct (actual : GF128Bit.Word)
    (fresh : BitVec 2176 → BitVec 32)
    (freshCorrect : ∀ delta, fresh delta =
      packedRows (visibleRows actual) delta)
    (events : List (BitVec 2176 × Bool)) :
    CorrectState actual (trace fresh events) := by
  unfold trace
  have maintain (items : List (BitVec 2176 × Bool)) (state : State)
      (correct : CorrectState actual state) :
      CorrectState actual
        (items.foldl (fun state event => step fresh event.2 state event.1)
          state) := by
    induction items generalizing state with
    | nil => exact correct
    | cons event rest ih =>
        apply ih
        exact step_correct actual fresh freshCorrect event.2 state correct event.1
  exact maintain events initial (initial_correct actual)

theorem python_trace_correct (actual : GF128Bit.Word)
    (events : List (BitVec 2176 × Bool)) :
    CorrectState actual (trace (pythonFresh actual) events) :=
  trace_correct actual (pythonFresh actual) (python_fresh_correct actual) events

theorem csharp_trace_correct (actual : GF128Bit.Word)
    (events : List (BitVec 2176 × Bool)) :
    CorrectState actual (trace (csharpFresh actual) events) :=
  trace_correct actual (csharpFresh actual) (csharp_fresh_correct actual) events

def observed (fresh : BitVec 2176 → BitVec 32)
    (events : List (BitVec 2176 × Bool)) (next : BitVec 2176) : Bool :=
  decide ((step fresh false (trace fresh events) next).effect.toNat = 0)

/-- For every finite prior transcript and any next query, memoization and
eviction yield exactly the pure packed observation. -/
theorem observed_eq_packed (actual : GF128Bit.Word)
    (fresh : BitVec 2176 → BitVec 32)
    (freshCorrect : ∀ delta, fresh delta =
      packedRows (visibleRows actual) delta)
    (events : List (BitVec 2176 × Bool)) (next : BitVec 2176) :
    observed fresh events next =
      GCM64PackedBoolean64.packedObservation actual next.toNat := by
  let state := trace fresh events
  have correct := trace_correct actual fresh freshCorrect events
  have deltaCorrect := chosen_delta_correct actual state.cache
    correct.2 fresh freshCorrect (state.previous ^^^ next)
  change decide ((state.effect ^^^ chosenDelta state.cache fresh
    (state.previous ^^^ next)).toNat = 0) = _
  exact cache_accepts_eq_packed actual state.previous next state.effect _
    correct.1 deltaCorrect

theorem python_observed_eq_packed (actual : GF128Bit.Word)
    (events : List (BitVec 2176 × Bool)) (next : BitVec 2176) :
    observed (pythonFresh actual) events next =
      GCM64PackedBoolean64.packedObservation actual next.toNat :=
  observed_eq_packed actual (pythonFresh actual)
    (python_fresh_correct actual) events next

theorem csharp_observed_eq_packed (actual : GF128Bit.Word)
    (events : List (BitVec 2176 × Bool)) (next : BitVec 2176) :
    observed (csharpFresh actual) events next =
      GCM64PackedBoolean64.packedObservation actual next.toNat :=
  observed_eq_packed actual (csharpFresh actual)
    (csharp_fresh_correct actual) events next

end Cryptopals.GCM64MemoizedEffect64
