import Rsa39CandidateController

/-!
Source-shaped default 1024-bit prime search. A flat entropy-call history is
folded into candidate and lazy Miller–Rabin witness phases. Candidate slots
are numbered up to `2^17`; within each candidate, call zero samples the
word and calls one through eighty sample witnesses. The witness verdict is
an explicit deterministic parameter until the source's Miller–Rabin
arithmetic and strong-liar law are proved in Round 04c.
-/

namespace Cryptopals.Rsa39PrimeController

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory

set_option exponentiation.threshold 1000000

inductive PrimePhase where
  | candidate (trial : Nat)
  | witness (trial word passed : Nat)
  | found (word : Nat)
  | aborted
deriving DecidableEq

def primePhaseStep (passes : Nat → Nat → Bool)
    (phase : PrimePhase) (result : Option Nat) : PrimePhase :=
  match phase with
  | .candidate trial =>
      match result with
      | none => .aborted
      | some word =>
          if candidateScreen (candidateWord word) then
            .witness trial word 0
          else .candidate (trial + 1)
  | .witness trial word passed =>
      match result with
      | none => .aborted
      | some value =>
          if witnessAccepted passes (candidateWord word) (some value) then
            if passed + 1 = 80 then .found word
            else .witness trial word (passed + 1)
          else .candidate (trial + 1)
  | .found word => .found word
  | .aborted => .aborted

def primePhaseAt (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) : PrimePhase :=
  answers.foldl (primePhaseStep passes) (.candidate 0)

theorem primePhaseStep_some_ne_aborted
    (passes : Nat → Nat → Bool) (phase : PrimePhase) (value : Nat)
    (hPhase : phase ≠ .aborted) :
    primePhaseStep passes phase (some value) ≠ .aborted := by
  cases phase with
  | candidate trial =>
      simp only [primePhaseStep]
      split_ifs <;> simp
  | witness trial word passed =>
      simp only [primePhaseStep]
      split_ifs <;> simp
  | found word => simp [primePhaseStep]
  | aborted => exact False.elim (hPhase rfl)

/-- The outer prime-search abort is attributable to an actual nested
bounded-sampler `none`; a mere candidate-cap exhaustion is different. -/
theorem primePhaseAt_abort_implies_sampler_none
    (passes : Nat → Nat → Bool) (answers : List (Option Nat))
    (hAbort : primePhaseAt passes answers = .aborted) :
    none ∈ answers := by
  have hFold : ∀ (phase : PrimePhase) (remaining : List (Option Nat)),
      phase ≠ .aborted → none ∉ remaining →
        remaining.foldl (primePhaseStep passes) phase ≠ .aborted := by
    intro phase remaining
    induction remaining generalizing phase with
    | nil =>
        intro hPhase _
        exact hPhase
    | cons result tail ih =>
        intro hPhase hNoNone
        have hResult : result ≠ none := by
          intro hNone
          exact hNoNone (hNone ▸ List.mem_cons_self)
        obtain ⟨value, rfl⟩ := Option.ne_none_iff_exists'.mp hResult
        simp only [List.foldl_cons]
        apply ih
        · exact primePhaseStep_some_ne_aborted passes phase value hPhase
        · exact fun hMember => hNoNone (List.mem_cons_of_mem _ hMember)
  by_contra hNoNone
  exact (hFold (.candidate 0) answers (by decide) hNoNone) hAbort

abbrev PrimeCall := CandidateIndex × CandidateCall × CallSpec

def primeCallOfPhase : PrimePhase → Option PrimeCall
  | .candidate trial =>
      if hTrial : trial < 2^17 then
        some (⟨trial, hTrial⟩, ⟨0, by decide⟩, candidateSpec)
      else none
  | .witness trial word passed =>
      if hTrial : trial < 2^17 then
        if hPassed : passed < 80 then
          some (⟨trial, hTrial⟩,
            ⟨passed + 1, by omega⟩, witnessSpec (candidateWord word))
        else none
      else none
  | .found _ => none
  | .aborted => none

def nextPrimeCall (passes : Nat → Nat → Bool)
    (state : RunState) : Option PrimeCall :=
  primeCallOfPhase (primePhaseAt passes state.answers)

def choosePrime (passes : Nat → Nat → Bool)
    (state : RunState) : Option CallSpec :=
  (nextPrimeCall passes state).map (fun call => call.2.2)

def tagPrime (round : RoundIndex) (side : SideIndex)
    (passes : Nat → Nat → Bool) (state : RunState) :
    Option (CallSlot × CallSpec) :=
  (nextPrimeCall passes state).map (fun call =>
    (Sum.inl (round, side, call.1, call.2.1), call.2.2))

theorem choosePrime_aborted (passes : Nat → Nat → Bool)
    (state : RunState)
    (hAbort : primePhaseAt passes state.answers = .aborted) :
    choosePrime passes state = none := by
  simp [choosePrime, nextPrimeCall, primeCallOfPhase, hAbort]

theorem choosePrime_found (passes : Nat → Nat → Bool)
    (state : RunState) (word : Nat)
    (hFound : primePhaseAt passes state.answers = .found word) :
    choosePrime passes state = none := by
  simp [choosePrime, nextPrimeCall, primeCallOfPhase, hFound]

theorem choosePrime_candidate_cap (passes : Nat → Nat → Bool)
    (state : RunState) (trial : Nat)
    (hPhase : primePhaseAt passes state.answers = .candidate trial)
    (hCap : 2^17 ≤ trial) :
    choosePrime passes state = none := by
  simp [choosePrime, nextPrimeCall, primeCallOfPhase, hPhase]
  simpa using hCap

theorem primeCallOfPhase_shape (phase : PrimePhase) (call : PrimeCall)
    (hCall : primeCallOfPhase phase = some call) :
    (call.2.1.val = 0 ∧ call.2.2 = candidateSpec) ∨
      (∃ word passed,
        call.2.1.val = passed + 1 ∧ passed < 80 ∧
        call.2.2 = witnessSpec (candidateWord word)) := by
  cases hPhase : phase with
  | candidate trial =>
      simp only [hPhase, primeCallOfPhase] at hCall
      split_ifs at hCall
      · cases hCall
        exact Or.inl ⟨rfl, rfl⟩
  | witness trial word passed =>
      simp only [hPhase, primeCallOfPhase] at hCall
      split_ifs at hCall with hTrial hPassed
      · cases hCall
        exact Or.inr ⟨word, passed, rfl, hPassed, rfl⟩
  | found word =>
      simp only [hPhase, primeCallOfPhase] at hCall
      cases hCall
  | aborted =>
      simp only [hPhase, primeCallOfPhase] at hCall
      cases hCall

theorem nextPrimeCall_shape (passes : Nat → Nat → Bool)
    (state : RunState) (call : PrimeCall)
    (hCall : nextPrimeCall passes state = some call) :
    (call.2.1.val = 0 ∧ call.2.2 = candidateSpec) ∨
      (∃ word passed,
        call.2.1.val = passed + 1 ∧ passed < 80 ∧
        call.2.2 = witnessSpec (candidateWord word)) :=
  primeCallOfPhase_shape (primePhaseAt passes state.answers) call hCall

theorem primeCallOfPhase_source_bounds (phase : PrimePhase)
    (call : PrimeCall)
    (hCall : primeCallOfPhase phase = some call) :
    (call.2.2.bound = 2^1024 ∧ call.2.2.width = 129) ∨
      (call.2.2.width = 128 ∧
        ∃ M : Nat,
          (M = 2^1022 ∨ M = 2^1023) ∧
          M ≤ call.2.2.bound ∧ call.2.2.bound < 2 * M) := by
  rcases primeCallOfPhase_shape phase call hCall with
      ⟨_, hCandidate⟩ | ⟨word, _, _, _, hWitness⟩
  · exact Or.inl (by simp [hCandidate, candidateSpec])
  · rw [hWitness]
    exact Or.inr ⟨rfl, witness_spec_upper_half word⟩

theorem tagPrime_slot (round : RoundIndex) (side : SideIndex)
    (passes : Nat → Nat → Bool) (state : RunState)
    (slot : CallSlot) (spec : CallSpec)
    (hTag : tagPrime round side passes state = some (slot, spec)) :
    ∃ candidateIndex : CandidateIndex, ∃ ordinal : CandidateCall,
      slot = Sum.inl (round, side, candidateIndex, ordinal) ∧
      callIndex slot =
        candidateCallIndex round side candidateIndex ordinal ∧
      ((ordinal.val = 0 ∧ spec = candidateSpec) ∨
        ∃ word passed,
          ordinal.val = passed + 1 ∧ passed < 80 ∧
          spec = witnessSpec (candidateWord word)) := by
  unfold tagPrime at hTag
  cases hCall : nextPrimeCall passes state with
  | none => simp [hCall] at hTag
  | some selected =>
      obtain ⟨candidateIndex, ordinal, chosen⟩ := selected
      simp only [hCall, Option.map_some, Option.some.injEq,
        Prod.mk.injEq] at hTag
      refine ⟨candidateIndex, ordinal, hTag.1.symm, ?_, ?_⟩
      · rw [← hTag.1]
        rfl
      · rw [← hTag.2]
        exact nextPrimeCall_shape passes state
          (candidateIndex, ordinal, chosen) hCall

theorem tagPrime_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (round : RoundIndex) (side : SideIndex)
    (passes : Nat → Nat → Bool)
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (slot : CallSlot) (spec : CallSpec) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | taggedNextCall (choosePrime passes)
        (tagPrime round side passes)
        (fun index => bytes index ω) steps start =
          some (offset, (slot, spec))} =
            pastBytes bytes offset ⁻¹' pastEvent :=
  taggedNextCall_fiber_is_prefix
    (choosePrime passes) (tagPrime round side passes)
    bytes steps start offset (slot, spec)

end Cryptopals.Rsa39PrimeController
