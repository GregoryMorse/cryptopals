import Rsa39PrimeController

/-!
Source-shaped default RSA key-generation call schedule: two capped prime
searches per pair round, at most 256 pair rounds, and two 80-witness
`FromPrimes` rechecks after a distinct full-width pair. All entropy calls
are tagged with the existing candidate or recheck `CallSlot`. The witness
verdict remains the deterministic Round 04c parameter.
-/

namespace Cryptopals.Rsa39KeyController

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory

set_option exponentiation.threshold 1000000

inductive KeyPhase where
  | first (round : Nat) (prime : PrimePhase)
  | second (round firstWord : Nat) (prime : PrimePhase)
  | recheckFirst (round firstWord secondWord used : Nat)
  | recheckSecond (round firstWord secondWord used : Nat)
  | found (firstWord secondWord : Nat)
  | aborted
deriving DecidableEq

def pairReady (firstWord secondWord : Nat) : Bool :=
  candidateWord firstWord != candidateWord secondWord &&
    Nat.size (candidateWord firstWord * candidateWord secondWord) == 2048

/-- The source's `bit_length == 2048` pair check is exactly the lower
half-width threshold already used by the mathematical pair model. -/
theorem pairReady_true_iff (firstWord secondWord : Nat) :
    pairReady firstWord secondWord = true ↔
      candidateWord firstWord ≠ candidateWord secondWord ∧
        2^2047 ≤ candidateWord firstWord * candidateWord secondWord := by
  have hp := (candidateWord_range firstWord).2
  have hq := (candidateWord_range secondWord).2
  have hqPositive : 0 < candidateWord secondWord := by
    have hLower := (candidateWord_range secondWord).1
    positivity
  have hUpper : candidateWord firstWord * candidateWord secondWord <
      2^2048 := by
    have hPower : 2^1024 * 2^1024 = 2^2048 := by decide
    calc
      candidateWord firstWord * candidateWord secondWord <
          2^1024 * candidateWord secondWord :=
        Nat.mul_lt_mul_of_pos_right hp hqPositive
      _ < 2^1024 * 2^1024 :=
        Nat.mul_lt_mul_of_pos_left hq (by positivity)
      _ = 2^2048 := hPower
  have hSize :
      Nat.size (candidateWord firstWord * candidateWord secondWord) = 2048 ↔
        2^2047 ≤ candidateWord firstWord * candidateWord secondWord := by
    constructor
    · intro hEquals
      apply Nat.lt_size.mp
      omega
    · intro hLower
      have hSizeLower := Nat.lt_size.mpr hLower
      have hSizeUpper := Nat.size_le.mpr hUpper
      omega
  simp [pairReady, hSize]

def coreOfWord (word : Nat) : Fin (2^1022) :=
  ⟨(word / 2) % 2^1022, Nat.mod_lt _ (by positivity)⟩

theorem pairReady_eq_pairGood (firstWord secondWord : Nat) :
    pairReady firstWord secondWord = true ↔
      pairGood (coreOfWord firstWord, coreOfWord secondWord) = true := by
  rw [pairReady_true_iff]
  have hFirst : candidateWord firstWord =
      candidate (coreOfWord firstWord) := rfl
  have hSecond : candidateWord secondWord =
      candidate (coreOfWord secondWord) := rfl
  rw [hFirst, hSecond]
  simp only [pairGood, decide_eq_true_eq]
  have hPower : 2^2048 = 2 * 2^2047 := by decide
  constructor
  · rintro ⟨hDistinct, hLower⟩
    constructor
    · intro hEqual
      exact hDistinct (congrArg candidate hEqual)
    · rw [hPower]
      omega
  · rintro ⟨hDistinct, hLower⟩
    constructor
    · intro hEqual
      exact hDistinct (candidate_injective hEqual)
    · rw [hPower] at hLower
      omega

def keyPhaseStep (passes : Nat → Nat → Bool)
    (phase : KeyPhase) (result : Option Nat) : KeyPhase :=
  match phase with
  | .first round prime =>
      match primePhaseStep passes prime result with
      | .found word => .second round word (.candidate 0)
      | .aborted => .aborted
      | next => .first round next
  | .second round firstWord prime =>
      match primePhaseStep passes prime result with
      | .found secondWord =>
          if pairReady firstWord secondWord then
            .recheckFirst round firstWord secondWord 0
          else .first (round + 1) (.candidate 0)
      | .aborted => .aborted
      | next => .second round firstWord next
  | .recheckFirst round firstWord secondWord used =>
      match result with
      | none => .aborted
      | some sample =>
          if passes (candidateWord firstWord) (2 + sample) then
            if used + 1 = 80 then
              .recheckSecond round firstWord secondWord 0
            else .recheckFirst round firstWord secondWord (used + 1)
          else .aborted
  | .recheckSecond round firstWord secondWord used =>
      match result with
      | none => .aborted
      | some sample =>
          if passes (candidateWord secondWord) (2 + sample) then
            if used + 1 = 80 then .found firstWord secondWord
            else .recheckSecond round firstWord secondWord (used + 1)
          else .aborted
  | .found firstWord secondWord => .found firstWord secondWord
  | .aborted => .aborted

def keyPhaseAt (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) : KeyPhase :=
  answers.foldl (keyPhaseStep passes) (.first 0 (.candidate 0))

def callOfKeyPhase : KeyPhase → Option (CallSlot × CallSpec)
  | .first round prime =>
      if hRound : round < 256 then
        (primeCallOfPhase prime).map (fun call =>
          (Sum.inl (⟨round, hRound⟩,
            (⟨0, by decide⟩ : SideIndex), call.1, call.2.1),
            call.2.2))
      else none
  | .second round _ prime =>
      if hRound : round < 256 then
        (primeCallOfPhase prime).map (fun call =>
          (Sum.inl (⟨round, hRound⟩,
            (⟨1, by decide⟩ : SideIndex), call.1, call.2.1),
            call.2.2))
      else none
  | .recheckFirst round firstWord _ used =>
      if hRound : round < 256 then
        if hUsed : used < 80 then
          some (Sum.inr (⟨round, hRound⟩,
            (⟨0, by decide⟩ : SideIndex), ⟨used, hUsed⟩),
            witnessSpec (candidateWord firstWord))
        else none
      else none
  | .recheckSecond round _ secondWord used =>
      if hRound : round < 256 then
        if hUsed : used < 80 then
          some (Sum.inr (⟨round, hRound⟩,
            (⟨1, by decide⟩ : SideIndex), ⟨used, hUsed⟩),
            witnessSpec (candidateWord secondWord))
        else none
      else none
  | .found _ _ => none
  | .aborted => none

def tagKey (passes : Nat → Nat → Bool)
    (state : RunState) : Option (CallSlot × CallSpec) :=
  callOfKeyPhase (keyPhaseAt passes state.answers)

def chooseKey (passes : Nat → Nat → Bool)
    (state : RunState) : Option CallSpec :=
  (tagKey passes state).map Prod.snd

theorem chooseKey_found (passes : Nat → Nat → Bool)
    (state : RunState) (firstWord secondWord : Nat)
    (hFound : keyPhaseAt passes state.answers =
      .found firstWord secondWord) :
    chooseKey passes state = none := by
  simp [chooseKey, tagKey, callOfKeyPhase, hFound]

theorem chooseKey_aborted (passes : Nat → Nat → Bool)
    (state : RunState)
    (hAbort : keyPhaseAt passes state.answers = .aborted) :
    chooseKey passes state = none := by
  simp [chooseKey, tagKey, callOfKeyPhase, hAbort]

theorem callOfKeyPhase_source_bounds (phase : KeyPhase)
    (slot : CallSlot) (spec : CallSpec)
    (hCall : callOfKeyPhase phase = some (slot, spec)) :
    (spec.bound = 2^1024 ∧ spec.width = 129) ∨
      (spec.width = 128 ∧
        ∃ M : Nat,
          (M = 2^1022 ∨ M = 2^1023) ∧
          M ≤ spec.bound ∧ spec.bound < 2 * M) := by
  cases phase with
  | first round prime =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hPrime : primeCallOfPhase prime with
      | none => simp [hPrime] at hCall
      | some call =>
          simp only [hPrime, Option.map_some,
            Option.some.injEq, Prod.mk.injEq] at hCall
          rw [← hCall.2]
          exact primeCallOfPhase_source_bounds prime call hPrime
  | second round firstWord prime =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hPrime : primeCallOfPhase prime with
      | none => simp [hPrime] at hCall
      | some call =>
          simp only [hPrime, Option.map_some,
            Option.some.injEq, Prod.mk.injEq] at hCall
          rw [← hCall.2]
          exact primeCallOfPhase_source_bounds prime call hPrime
  | recheckFirst round firstWord secondWord used =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hCall
      exact Or.inr ⟨rfl, witness_spec_upper_half firstWord⟩
  | recheckSecond round firstWord secondWord used =>
      simp only [callOfKeyPhase] at hCall
      split_ifs at hCall
      cases hCall
      exact Or.inr ⟨rfl, witness_spec_upper_half secondWord⟩
  | found firstWord secondWord => simp [callOfKeyPhase] at hCall
  | aborted => simp [callOfKeyPhase] at hCall

theorem mask_eq_of_half (exponent bound : Nat)
    (hLower : 2^exponent ≤ bound)
    (hUpper : bound < 2 * 2^exponent) :
    2^(Nat.size bound) = 2 * 2^exponent := by
  have hPower : 2 * 2^exponent = 2^(exponent + 1) := by
    rw [pow_succ]
    ring
  have hSizeLower := Nat.lt_size.mpr hLower
  have hSizeUpper : Nat.size bound ≤ exponent + 1 :=
    Nat.size_le.mpr (by rw [← hPower]; exact hUpper)
  have hSize : Nat.size bound = exponent + 1 := by omega
  calc
    2^(Nat.size bound) = 2^(exponent + 1) := by rw [hSize]
    _ = 2 * 2^exponent := hPower.symm

/-- Every call emitted by the default key controller meets the exact
finite raw-space/mask/upper-half hypotheses of `Rsa39CursorOsLaw`. -/
theorem callOfKeyPhase_sampler_parameters (phase : KeyPhase)
    (slot : CallSlot) (spec : CallSpec)
    (hCall : callOfKeyPhase phase = some (slot, spec)) :
    ∃ H M : Nat,
      256^spec.width = H * (2 * M) ∧
      2^(Nat.size spec.bound) = 2 * M ∧
      0 < H ∧ 0 < M ∧ M ≤ spec.bound ∧
      spec.bound < 2 * M := by
  rcases callOfKeyPhase_source_bounds phase slot spec hCall with
      ⟨hBound, hWidth⟩ |
      ⟨hWidth, M, hPower, hLower, hUpper⟩
  · refine ⟨128, 2^1024, ?_, ?_, by decide, by positivity,
      by rw [hBound], ?_⟩
    · simpa only [hWidth] using candidate_raw_space
    · rw [hBound, Nat.size_pow, pow_succ]
      ring
    · rw [hBound]
      omega
  · rcases hPower with rfl | rfl
    · refine ⟨2, 2^1022, ?_, ?_, by decide, by positivity,
        hLower, hUpper⟩
      · simpa only [hWidth] using witness_raw_space_lower
      · exact mask_eq_of_half 1022 spec.bound hLower hUpper
    · refine ⟨1, 2^1023, ?_, ?_, by decide, by positivity,
        hLower, hUpper⟩
      · simpa only [hWidth] using witness_raw_space_upper
      · exact mask_eq_of_half 1023 spec.bound hLower hUpper

/-- The entire default key-generation call descriptor, including whether
it is a candidate/witness or `FromPrimes` recheck slot, depends only on the
bytes already consumed before that call. -/
theorem tagKey_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (passes : Nat → Nat → Bool)
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (slot : CallSlot) (spec : CallSpec) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | taggedNextCall (chooseKey passes) (tagKey passes)
        (fun index => bytes index ω) steps start =
          some (offset, (slot, spec))} =
            pastBytes bytes offset ⁻¹' pastEvent :=
  taggedNextCall_fiber_is_prefix
    (chooseKey passes) (tagKey passes)
    bytes steps start offset (slot, spec)

end Cryptopals.Rsa39KeyController
