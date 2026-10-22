import Rsa39AdaptiveCursorTrace
import Rsa39GeneralSampler
import Rsa39SamplerCallSchedule

/-!
One default-size RSA prime-candidate iteration. The controller reads one
1024-bit candidate word, applies the deterministic e=3 and small-prime
screens, and then reads up to 80 lazy Miller–Rabin witnesses. `passes` is
the deterministic witness-report function; its arithmetic and strong-liar
law belong to the following Challenge 39 proof round.
-/

namespace Cryptopals.Rsa39CandidateController

open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39GeneralSampler
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def candidateWord (word : Nat) : Nat :=
  2^1023 + 2 * ((word / 2) % 2^1022) + 1

def smallDivisors : List Nat :=
  [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]

def candidateScreen (candidate : Nat) : Bool :=
  decide (Nat.gcd (candidate - 1) 3 = 1) &&
    !smallDivisors.any (fun divisor => candidate % divisor == 0)

def witnessAccepted (passes : Nat → Nat → Bool)
    (candidate : Nat) (sample : Option Nat) : Bool :=
  match sample with
  | none => false
  | some value => passes candidate (2 + value)

def candidateSpec : CallSpec := ⟨2^1024, 129⟩

def witnessSpec (candidate : Nat) : CallSpec :=
  ⟨candidate - 3, 128⟩

def chooseCandidate (passes : Nat → Nat → Bool)
    (state : RunState) : Option CallSpec :=
  match state.answers with
  | [] => some candidateSpec
  | none :: _ => none
  | some word :: witnesses =>
      let candidate := candidateWord word
      if candidateScreen candidate &&
          witnesses.length < 80 &&
          witnesses.all (witnessAccepted passes candidate) then
        some (witnessSpec candidate)
      else none

theorem candidateWord_range (word : Nat) :
    2^1023 ≤ candidateWord word ∧
      candidateWord word < 2^1024 := by
  have hCore : (word / 2) % 2^1022 < 2^1022 :=
    Nat.mod_lt _ (by positivity)
  have hDouble : 2^1024 = 2 * 2^1023 := by decide
  have hHalf : 2^1023 = 2 * 2^1022 := by decide
  dsimp [candidateWord]
  omega

theorem candidateWord_above_small_divisors (word divisor : Nat)
    (hDivisor : divisor ∈ smallDivisors) :
    divisor < candidateWord word := by
  have hSmall : divisor ≤ 37 := by
    simp only [smallDivisors, List.mem_cons,
      List.not_mem_nil, or_false] at hDivisor
    omega
  have hLarge : 37 < 2^1023 := by decide
  have hRange := (candidateWord_range word).1
  omega

theorem candidateWord_eq_core (word : Nat) :
    candidateWord word =
      candidate ⟨(word / 2) % 2^1022,
        Nat.mod_lt _ (by positivity)⟩ := rfl

theorem witness_spec_width (word : Nat) :
    (Nat.size (witnessSpec (candidateWord word)).bound + 7) / 8 =
      (witnessSpec (candidateWord word)).width := by
  have hRange := candidateWord_range word
  have hGap : 2^1022 + 3 ≤ 2^1023 := by decide
  change (Nat.size (candidateWord word - 3) + 7) / 8 = 128
  exact witness_source_width (candidateWord word - 3)
    (by omega) (by omega)

theorem witness_spec_upper_half (word : Nat) :
    ∃ M : Nat,
      (M = 2^1022 ∨ M = 2^1023) ∧
      M ≤ (witnessSpec (candidateWord word)).bound ∧
      (witnessSpec (candidateWord word)).bound < 2 * M := by
  rw [candidateWord_eq_core]
  exact witness_bound_upper_half
    ⟨(word / 2) % 2^1022, Nat.mod_lt _ (by positivity)⟩

theorem chooseCandidate_call_limit (passes : Nat → Nat → Bool)
    (state : RunState) (spec : CallSpec)
    (hCall : chooseCandidate passes state = some spec) :
    state.answers.length < 81 := by
  cases state with
  | mk answers cursor =>
      cases answers with
      | nil => simp
      | cons head tail =>
          cases head with
          | none => simp [chooseCandidate] at hCall
          | some word =>
              change (if candidateScreen (candidateWord word) &&
                tail.length < 80 &&
                tail.all (witnessAccepted passes (candidateWord word))
                then some (witnessSpec (candidateWord word))
                else none) = some spec at hCall
              split_ifs at hCall with hEnabled
              · have hLength : tail.length < 80 := by
                  simp only [Bool.and_eq_true_eq_eq_true_and_eq_true,
                    decide_eq_true_eq] at hEnabled
                  exact hEnabled.1.2
                simp only [List.length_cons]
                omega

theorem chooseCandidate_spec_cases (passes : Nat → Nat → Bool)
    (state : RunState) (spec : CallSpec)
    (hCall : chooseCandidate passes state = some spec) :
    spec = candidateSpec ∨
      ∃ word, spec = witnessSpec (candidateWord word) := by
  cases hAnswers : state.answers with
  | nil =>
      left
      simpa [chooseCandidate, hAnswers] using hCall.symm
  | cons head tail =>
      cases head with
      | none => simp [chooseCandidate, hAnswers] at hCall
      | some word =>
          right
          refine ⟨word, ?_⟩
          simp only [chooseCandidate, hAnswers] at hCall
          split_ifs at hCall
          exact (Option.some.inj hCall).symm

theorem chooseCandidate_source_bounds (passes : Nat → Nat → Bool)
    (state : RunState) (spec : CallSpec)
    (hCall : chooseCandidate passes state = some spec) :
    (spec.bound = 2^1024 ∧ spec.width = 129) ∨
      (spec.width = 128 ∧
        ∃ M : Nat,
          (M = 2^1022 ∨ M = 2^1023) ∧
          M ≤ spec.bound ∧ spec.bound < 2 * M) := by
  rcases chooseCandidate_spec_cases passes state spec hCall with
      hCandidate | ⟨word, hWitness⟩
  · exact Or.inl (by simp [hCandidate, candidateSpec])
  · subst spec
    exact Or.inr ⟨rfl, witness_spec_upper_half word⟩

/-- Call zero is the candidate word; calls one through eighty are the lazy
witnesses. The ordinal is derived from the number of completed samplers. -/
def candidateCallWithOrdinal (passes : Nat → Nat → Bool)
    (state : RunState) : Option (CandidateCall × CallSpec) :=
  match h : chooseCandidate passes state with
  | none => none
  | some spec =>
      some (⟨state.answers.length,
        chooseCandidate_call_limit passes state spec h⟩, spec)

theorem candidateCallWithOrdinal_spec (passes : Nat → Nat → Bool)
    (state : RunState) :
    (candidateCallWithOrdinal passes state).map Prod.snd =
      chooseCandidate passes state := by
  unfold candidateCallWithOrdinal
  split <;> simp_all

theorem candidateCallWithOrdinal_index (passes : Nat → Nat → Bool)
    (state : RunState) (ordinal : CandidateCall) (spec : CallSpec)
    (hCall : candidateCallWithOrdinal passes state =
      some (ordinal, spec)) :
    ordinal.val = state.answers.length := by
  unfold candidateCallWithOrdinal at hCall
  split at hCall
  · cases hCall
  · cases hCall
    rfl

def candidateTagged (round : RoundIndex) (side : SideIndex)
    (candidateIndex : CandidateIndex)
    (passes : Nat → Nat → Bool) (state : RunState) :
    Option (CallSlot × CallSpec) :=
  (candidateCallWithOrdinal passes state).map
    (fun (ordinal, spec) =>
      (Sum.inl (round, side, candidateIndex, ordinal), spec))

theorem candidateTagged_slot (round : RoundIndex) (side : SideIndex)
    (candidateIndex : CandidateIndex)
    (passes : Nat → Nat → Bool) (state : RunState)
    (slot : CallSlot) (spec : CallSpec)
    (hCall : candidateTagged round side candidateIndex passes state =
      some (slot, spec)) :
    ∃ ordinal : CandidateCall,
      ordinal.val = state.answers.length ∧
      slot = Sum.inl (round, side, candidateIndex, ordinal) ∧
      callIndex slot = candidateCallIndex round side candidateIndex ordinal := by
  unfold candidateTagged at hCall
  cases hOrdinal : candidateCallWithOrdinal passes state with
  | none => simp [hOrdinal] at hCall
  | some selected =>
      obtain ⟨ordinal, chosen⟩ := selected
      simp only [hOrdinal, Option.map_some,
        Option.some.injEq, Prod.mk.injEq] at hCall
      refine ⟨ordinal,
        candidateCallWithOrdinal_index passes state ordinal chosen hOrdinal,
        hCall.1.symm, ?_⟩
      rw [← hCall.1]
      rfl

/-- Every realized candidate or witness slot is determined by the bytes
preceding its starting offset, including its round/side/candidate label. -/
theorem candidateTagged_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (round : RoundIndex) (side : SideIndex)
    (candidateIndex : CandidateIndex)
    (passes : Nat → Nat → Bool)
    (bytes : Nat → Ω → Fin 256)
    (steps : Nat) (start : RunState)
    (offset : Nat) (slot : CallSlot) (spec : CallSpec) :
    ∃ pastEvent : Set (Finset.range offset → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | taggedNextCall (chooseCandidate passes)
        (candidateTagged round side candidateIndex passes)
        (fun index => bytes index ω) steps start =
          some (offset, (slot, spec))} =
            pastBytes bytes offset ⁻¹' pastEvent :=
  taggedNextCall_fiber_is_prefix
    (chooseCandidate passes)
    (candidateTagged round side candidateIndex passes)
    bytes steps start offset (slot, spec)

end Cryptopals.Rsa39CandidateController
