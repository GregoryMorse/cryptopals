import Rsa39ExecutionOrder

/-!
The bounded-sampler abort event for the concrete Challenge 39 key controller.
This identifies an actual `sampleLoop = none` with the unique source call
slot visited at that step; it does not confuse a Miller–Rabin rejection
with a sampler abort. The IID-byte probability of each slot event is the
next part of Round 04b.
-/

namespace Cryptopals.Rsa39ObservedAbort

open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SourceCursor

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

/-- The `none` result of a *called* bounded sampler aborts key generation.
Ordinary composite and recheck failures are represented by `some` results
and remain distinct from this event. -/
theorem keyPhaseStep_none_aborted (passes : Nat → Nat → Bool)
    (phase : KeyPhase) (call : CallSlot × CallSpec)
    (hCall : callOfKeyPhase phase = some call) :
    keyPhaseStep passes phase none = .aborted := by
  cases phase with
  | first round prime =>
      cases prime with
      | candidate trial => simp [keyPhaseStep, primePhaseStep]
      | witness trial word passed =>
          simp [keyPhaseStep, primePhaseStep]
      | found word => simp [callOfKeyPhase, primeCallOfPhase] at hCall
      | aborted => simp [callOfKeyPhase, primeCallOfPhase] at hCall
  | second round firstWord prime =>
      cases prime with
      | candidate trial => simp [keyPhaseStep, primePhaseStep]
      | witness trial word passed =>
          simp [keyPhaseStep, primePhaseStep]
      | found word => simp [callOfKeyPhase, primeCallOfPhase] at hCall
      | aborted => simp [callOfKeyPhase, primeCallOfPhase] at hCall
  | recheckFirst round firstWord secondWord used =>
      simp [keyPhaseStep]
  | recheckSecond round firstWord secondWord used =>
      simp [keyPhaseStep]
  | found firstWord secondWord => simp [callOfKeyPhase] at hCall
  | aborted => simp [callOfKeyPhase] at hCall

def sourceStart : RunState := ⟨[], 0⟩

def runStateAt (passes : Nat → Nat → Bool)
    (bytes : Nat → Fin 256) (steps : Nat) : RunState :=
  stateAt (chooseKey passes) bytes steps sourceStart

/-- A source slot fails precisely when the sampler at a *real visit* to
that slot exhausts all 256 draws. The existential step is bounded by the
proved live-call budget; `no_repeated_live_slot` makes it unique. -/
def slotSamplerFault {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) : Prop :=
  ∃ steps : Nat, steps < 2^34 ∧
    ∃ spec : CallSpec,
      tagKey passes (runStateAt passes (fun index => bytes index ω)
        steps) = some (slot, spec) ∧
      (sampleLoop spec.bound spec.width
        (fun index => bytes index ω) 256
        (runStateAt passes (fun index => bytes index ω)
          steps).cursor).1 = none

def observedSamplerFault {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (ω : Ω) : Prop :=
  ∃ slot : CallSlot, slotSamplerFault passes bytes slot ω

theorem stateAt_add (choose : RunState → Option CallSpec)
    (bytes : Nat → Fin 256) (first later : Nat)
    (start : RunState) :
    stateAt choose bytes (first + later) start =
      stateAt choose bytes later (stateAt choose bytes first start) := by
  induction later with
  | zero => simp [stateAt]
  | succ later ih =>
      rw [Nat.add_succ]
      simp only [stateAt, ih]

theorem slotSamplerFault_unique_step {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (ω : Ω) (slot : CallSlot)
    (first second : Nat) (firstSpec secondSpec : CallSpec)
    (hFirst : tagKey passes
      (runStateAt passes (fun index => bytes index ω) first) =
        some (slot, firstSpec))
    (hSecond : tagKey passes
      (runStateAt passes (fun index => bytes index ω) second) =
        some (slot, secondSpec)) :
    first = second := by
  by_contra hDifferent
  rcases lt_or_gt_of_ne hDifferent with hLess | hGreater
  · have hShift : second = first + (second - first) := by omega
    have hLater : tagKey passes
        (stateAt (chooseKey passes) (fun index => bytes index ω)
          (second - first)
          (runStateAt passes (fun index => bytes index ω) first)) =
          some (slot, secondSpec) := by
      simpa only [runStateAt, ← stateAt_add, ← hShift] using hSecond
    exact no_repeated_live_slot passes
      (fun index => bytes index ω)
      (runStateAt passes (fun index => bytes index ω) first)
      (second - first) (by omega)
      firstSpec secondSpec slot hFirst hLater
  · have hShift : first = second + (first - second) := by omega
    have hLater : tagKey passes
        (stateAt (chooseKey passes) (fun index => bytes index ω)
          (first - second)
          (runStateAt passes (fun index => bytes index ω) second)) =
          some (slot, firstSpec) := by
      simpa only [runStateAt, ← stateAt_add, ← hShift] using hFirst
    exact no_repeated_live_slot passes
      (fun index => bytes index ω)
      (runStateAt passes (fun index => bytes index ω) second)
      (first - second) (by omega)
      secondSpec firstSpec slot hSecond hLater

/-- A real bounded-sampler exhaustion makes the next key-controller phase
terminal; it cannot silently turn into a skipped candidate or new round. -/
theorem sampled_none_aborts_next (passes : Nat → Nat → Bool)
    (bytes : Nat → Fin 256) (state : RunState)
    (slot : CallSlot) (spec : CallSpec)
    (hTag : tagKey passes state = some (slot, spec))
    (hNone : (sampleLoop spec.bound spec.width bytes 256
      state.cursor).1 = none) :
    keyPhaseAt passes
      (advance (chooseKey passes) bytes state).answers = .aborted := by
  have hChoose : chooseKey passes state = some spec := by
    simp only [chooseKey, hTag, Option.map_some]
  have hCall : callOfKeyPhase (keyPhaseAt passes state.answers) =
      some (slot, spec) := hTag
  simp only [advance, hChoose]
  rw [keyPhaseAt_append, hNone]
  exact keyPhaseStep_none_aborted passes
    (keyPhaseAt passes state.answers) (slot, spec) hCall

def candidateFault {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (ω : Ω) (round : RoundIndex) (side : SideIndex)
    (candidate : CandidateIndex) (call : CandidateCall) : Prop :=
  slotSamplerFault passes bytes
    (.inl (round, side, candidate, call)) ω

def recheckFault {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (ω : Ω) (round : RoundIndex) (side : SideIndex)
    (call : RecheckCall) : Prop :=
  slotSamplerFault passes bytes (.inr (round, side, call)) ω

/-- Every actual bounded-sampler exhaustion enters exactly one of the
finite `callIndex` cells used by the RSA total-failure union bound. -/
theorem observedSamplerFault_covered {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256) :
    {ω | observedSamplerFault passes bytes ω} ⊆
      ⋃ index : Fin (2^34),
        indexedFault (candidateFault passes bytes)
          (recheckFault passes bytes) index := by
  intro ω hFault
  obtain ⟨slot, hSlot⟩ := hFault
  apply Set.mem_iUnion.mpr
  refine ⟨callIndex slot, slot, rfl, ?_⟩
  cases slot with
  | inl position => exact hSlot
  | inr position => exact hSlot

theorem tagged_source_width_le (passes : Nat → Nat → Bool)
    (state : RunState) (slot : CallSlot) (spec : CallSpec)
    (hTag : tagKey passes state = some (slot, spec)) :
    spec.width ≤ 129 := by
  have hShape := callOfKeyPhase_source_bounds
    (keyPhaseAt passes state.answers) slot spec hTag
  rcases hShape with ⟨_, hWidth⟩ | ⟨hWidth, _⟩ <;>
    omega

theorem tagged_source_bound_le (passes : Nat → Nat → Bool)
    (state : RunState) (slot : CallSlot) (spec : CallSpec)
    (hTag : tagKey passes state = some (slot, spec)) :
    spec.bound ≤ 2^1024 := by
  have hShape := callOfKeyPhase_source_bounds
    (keyPhaseAt passes state.answers) slot spec hTag
  rcases hShape with ⟨hBound, _⟩ |
      ⟨_, M, hPower, _, hUpper⟩
  · omega
  · rcases hPower with rfl | rfl
    · have hLimit : 2 * 2^1022 ≤ 2^1024 := by decide
      omega
    · have hLimit : 2 * 2^1023 = 2^1024 := by decide
      omega

theorem advance_key_cursor_bound
    (passes : Nat → Nat → Bool) (bytes : Nat → Fin 256)
    (state : RunState) :
    (advance (chooseKey passes) bytes state).cursor ≤
      state.cursor + 256 * 129 := by
  cases hTag : tagKey passes state with
  | none =>
      have hChoose : chooseKey passes state = none := by
        simp only [chooseKey, hTag, Option.map_none]
      simp only [advance, hChoose]
      omega
  | some selected =>
      obtain ⟨slot, spec⟩ := selected
      have hChoose : chooseKey passes state = some spec := by
        simp only [chooseKey, hTag, Option.map_some]
      have hWidth := tagged_source_width_le passes state
        slot spec hTag
      have hCursor := (sampleLoop_cursor_bounds spec.bound
        spec.width 256 state.cursor bytes).2
      simp only [advance, hChoose]
      omega

theorem runStateAt_cursor_bound (passes : Nat → Nat → Bool)
    (bytes : Nat → Fin 256) (steps : Nat) :
    (runStateAt passes bytes steps).cursor ≤
      steps * (256 * 129) := by
  induction steps with
  | zero => simp [runStateAt, sourceStart, stateAt]
  | succ steps ih =>
      have hAdvance := advance_key_cursor_bound passes bytes
        (runStateAt passes bytes steps)
      change (runStateAt passes bytes (steps + 1)).cursor ≤ _
      simp only [runStateAt, stateAt] at ih hAdvance ⊢
      omega

/-- A valid source call in the proven finite schedule has a stopping
offset in a finite `2^50` byte window. This deliberately uses a loose
window; the earlier potential-call calculation gives a tighter `2^48`
bound, but no tightness is needed for stopped-offset mixing. -/
theorem tagged_cursor_lt (passes : Nat → Nat → Bool)
    (bytes : Nat → Fin 256) (steps : Nat)
    (hSteps : steps < 2^34) :
    (runStateAt passes bytes steps).cursor < 2^50 := by
  have hCursor := runStateAt_cursor_bound passes bytes steps
  omega

end Cryptopals.Rsa39ObservedAbort
