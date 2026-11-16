import Rsa39SamplerCallSchedule
import Rsa39SourcePairLaw
import Rsa39PrimeBudget
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Probability.UniformOn
import Mathlib.Probability.HasLaw
import Mathlib.MeasureTheory.Measure.Real

/-! A 256-round finite-table retry law for an ideal independent uniform
pair source. The source-specific pair population is established elsewhere;
coupling variable-length OS draws to this table remains separate. -/

namespace Cryptopals.Rsa39PairRetryLaw

open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Reliability
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39FailureEvents
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39PairPopulation
open ProbabilityTheory MeasureTheory

variable {Pair : Type*} [Fintype Pair] [DecidableEq Pair]

def rejected (accepted : Finset Pair) : Finset Pair :=
  Finset.univ \ accepted

def allRejected (accepted : Finset Pair) :
    Finset (Fin 256 → Pair) :=
  Fintype.piFinset (fun _ => rejected accepted)

theorem rejected_card_bound (accepted : Finset Pair)
    (hAcceptance : 3 * Fintype.card Pair ≤ 8 * accepted.card) :
    8 * (rejected accepted).card ≤ 5 * Fintype.card Pair := by
  have hSubset : accepted ⊆ Finset.univ := Finset.subset_univ _
  have hCard := Finset.card_sdiff_of_subset hSubset
  have hAccepted := Finset.card_le_card hSubset
  simp only [Finset.card_univ] at hCard hAccepted
  unfold rejected
  omega

omit [DecidableEq Pair] in
theorem published_pair_fraction
    (hPublished : PublishedThetaBound)
    (accepted : Finset Pair)
    (hPairCard : Fintype.card Pair = primeCores.card^2)
    (hAcceptedCard : accepted.card = sourceRectangle.card) :
    3 * Fintype.card Pair ≤ 8 * accepted.card := by
  have h := source_rectangle_fraction hPublished
    primeCores.card upperQuarter.card upperThird.card
    sourceRectangle.card rfl rfl rfl rfl
  simpa only [hPairCard, hAcceptedCard] using h

theorem allRejected_card (accepted : Finset Pair) :
    (allRejected accepted).card = (rejected accepted).card^256 := by
  rw [allRejected, Fintype.card_piFinset_const]

/-- The exact integer certificate for the ideal 256-round failure tail:
`2^160 * bad_tables ≤ all_tables`. No floating point or IID claim about the
host is hidden in this finite combinatorial statement. -/
theorem ideal_pair_retry_budget (accepted : Finset Pair)
    (hAcceptance : 3 * Fintype.card Pair ≤ 8 * accepted.card) :
    2^160 * (allRejected accepted).card ≤
      Fintype.card (Fin 256 → Pair) := by
  have hBad := rejected_card_bound accepted hAcceptance
  have hPow := Nat.pow_le_pow_left hBad 256
  have hNumeric := pair_search_256
  unfold MeetsFailureBound at hNumeric
  rw [allRejected_card, Fintype.card_pi_const]
  have hScaled : 5^256 * (2^160 * (rejected accepted).card^256) ≤
      5^256 * (Fintype.card Pair)^256 := by
    calc
      5^256 * (2^160 * (rejected accepted).card^256) =
          (5^256 * 2^160) * (rejected accepted).card^256 := by ring
      _ ≤ 8^256 * (rejected accepted).card^256 :=
        Nat.mul_le_mul_right _ hNumeric
      _ = (8 * (rejected accepted).card)^256 := by rw [mul_pow]
      _ ≤ (5 * Fintype.card Pair)^256 := hPow
      _ = 5^256 * (Fintype.card Pair)^256 := by rw [mul_pow]
  exact Nat.le_of_mul_le_mul_left hScaled (by positivity)

theorem uniform_pair_retry_bound (accepted : Finset Pair)
    [Nonempty Pair] [MeasurableSpace (Fin 256 → Pair)]
    [MeasurableSingletonClass (Fin 256 → Pair)]
    (hAcceptance : 3 * Fintype.card Pair ≤ 8 * accepted.card) :
    (uniformOn (Set.univ : Set (Fin 256 → Pair))).real
      (allRejected accepted : Set (Fin 256 → Pair)) ≤
        (1 : ℝ) / 2^160 := by
  classical
  have hUniform := uniformOn_apply_finset
    (s := (Finset.univ : Finset (Fin 256 → Pair)))
    (t := allRejected accepted)
  simp only [Finset.univ_inter, Finset.card_univ] at hUniform
  have hUniform' : uniformOn Set.univ
      (allRejected accepted : Set (Fin 256 → Pair)) =
        ((allRejected accepted).card : ENNReal) /
          Fintype.card (Fin 256 → Pair) := by
    simpa using hUniform
  rw [measureReal_def, hUniform']
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  have hNat := ideal_pair_retry_budget accepted hAcceptance
  have hReal : (2^160 : ℝ) * (allRejected accepted).card ≤
      Fintype.card (Fin 256 → Pair) := by exact_mod_cast hNat
  have hDen : (0 : ℝ) < Fintype.card (Fin 256 → Pair) := by
    exact_mod_cast Fintype.card_pos
  apply (div_le_iff₀ hDen).mpr
  nlinarith

theorem source_pair_retry_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (accepted : Finset Pair)
    [Nonempty Pair] [MeasurableSpace (Fin 256 → Pair)]
    [MeasurableSingletonClass (Fin 256 → Pair)]
    (hAcceptance : 3 * Fintype.card Pair ≤ 8 * accepted.card)
    (draws : Ω → Fin 256 → Pair)
    (hLaw : HasLaw draws
      (uniformOn (Set.univ : Set (Fin 256 → Pair))) P) :
    P.real {ω | draws ω ∈ allRejected accepted} ≤
      (1 : ℝ) / 2^160 := by
  have hMeas : MeasurableSet
      (allRejected accepted : Set (Fin 256 → Pair)) :=
    Finset.measurableSet _
  have hTransfer : P {ω | draws ω ∈ allRejected accepted} =
      uniformOn (Set.univ : Set (Fin 256 → Pair))
        (allRejected accepted : Set (Fin 256 → Pair)) := by
    exact hLaw.measure_eq
      (p := fun table => table ∈ allRejected accepted) hMeas
  rw [measureReal_def, hTransfer]
  exact uniform_pair_retry_bound accepted hAcceptance

/-- Compose the exact pair-table tail with the source-indexed primality and
sampler budgets. The latent-pair law and its coverage of the actual host
rounds are explicit, rather than silently inferred from fixed-key fixtures. -/
theorem scheduled_failure_with_pair_law
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (recheckAbort : Set Ω)
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop)
    (hCandidateCause : ∀ ω round side candidate,
      table ω round side candidate = none →
        ∃ call, candidateFault ω round side candidate call)
    (hRecheckCause : ∀ ω ∈ recheckAbort,
      ∃ round side call, recheckFault ω round side call)
    (hMrSlot : ∀ round side candidate,
      P.real {ω | disagreeAt (table ω) round side candidate} ≤
        (1 : ℝ) / 2^160)
    (hPrimeSlot : ∀ round side,
      P.real {ω | exhaustedAt (table ω) round side} ≤
        (1 : ℝ) / 2^192)
    (hCandidateCall : ∀ round side candidate call,
      P.real {ω | candidateFault ω round side candidate call} ≤
        (1 : ℝ) / 2^256)
    (hRecheckCall : ∀ round side call,
      P.real {ω | recheckFault ω round side call} ≤
        (1 : ℝ) / 2^256)
    (accepted : Finset Pair)
    [Nonempty Pair] [MeasurableSpace (Fin 256 → Pair)]
    [MeasurableSingletonClass (Fin 256 → Pair)]
    (hAcceptance : 3 * Fintype.card Pair ≤ 8 * accepted.card)
    (pairs : Ω → Fin 256 → Pair)
    (hPairLaw : HasLaw pairs
      (uniformOn (Set.univ : Set (Fin 256 → Pair))) P)
    (hPairCover :
      {ω | CleanPairExhaustion (scheduledRounds (table ω))} ⊆
        {ω | pairs ω ∈ allRejected accepted}) :
    P.real ({ω | TotalFailure (scheduledRounds (table ω))} ∪
      recheckAbort) < (1 : ℝ) / 2^128 := by
  have hPair : P.real
      {ω | CleanPairExhaustion (scheduledRounds (table ω))} ≤
        (1 : ℝ) / 2^160 :=
    le_trans (measureReal_mono hPairCover)
      (source_pair_retry_bound P accepted hAcceptance pairs hPairLaw)
  exact scheduled_failure_from_calls P table recheckAbort
    candidateFault recheckFault hCandidateCause hRecheckCause
    hMrSlot hPrimeSlot hCandidateCall hRecheckCall hPair

end Cryptopals.Rsa39PairRetryLaw
