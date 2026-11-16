import Rsa39PairRetryLaw
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum

/-!
Adaptive retry tails for Challenge 39. A one-step conditional bound is stated
as a measure inequality on nested prefix events. This is the shape needed for
consecutive fresh OS draws whose number depends on earlier rejections; the
source-to-OS step law is still an explicit obligation.
-/

namespace Cryptopals.Rsa39AdaptiveTail

open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Reliability
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39FailureEvents
open Cryptopals.Rsa39SamplerCallSchedule
open MeasureTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem adaptive_prefix_tail
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (failurePrefix : Nat → Set Ω) (count : Nat) (ratio : ℝ)
    (hRatio : 0 ≤ ratio)
    (hZero : failurePrefix 0 = Set.univ)
    (hStep : ∀ k < count,
      P.real (failurePrefix (k + 1)) ≤ ratio * P.real (failurePrefix k)) :
    P.real (failurePrefix count) ≤ ratio^count := by
  have hAll : ∀ k ≤ count, P.real (failurePrefix k) ≤ ratio^k := by
    intro k
    induction k with
    | zero =>
        intro _
        simp [hZero, measureReal_def]
    | succ k ih =>
        intro hk
        have hPrev : k ≤ count := by omega
        calc
          P.real (failurePrefix (k + 1)) ≤ ratio * P.real (failurePrefix k) :=
            hStep k (by omega)
          _ ≤ ratio * ratio^k :=
            mul_le_mul_of_nonneg_left (ih hPrev) hRatio
          _ = ratio^(k + 1) := by rw [pow_succ]; ring
  exact hAll count le_rfl

/-- Convert a conditional success mass into a one-step failure contraction.
The set-theoretic partition is proved separately for the source scans. -/
theorem hazard_step
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (current next success : Set Ω) (hit : ℝ)
    (hNext : next ⊆ current)
    (hSuccess : success ⊆ current)
    (hDisjoint : Disjoint next success)
    (hMeasSuccess : MeasurableSet success)
    (hHit : hit * P.real current ≤ P.real success) :
    P.real next ≤ (1 - hit) * P.real current := by
  have hUnion := measureReal_union (μ := P) hDisjoint hMeasSuccess
  have hMono : P.real (next ∪ success) ≤ P.real current :=
    measureReal_mono (Set.union_subset hNext hSuccess)
  rw [hUnion] at hMono
  nlinarith

/-- A prefix ends when the next trial is not another clean rejection.
This escape also includes a sampler abort, which is charged separately by
the per-call fault budget. -/
theorem escape_step
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (current next : Set Ω) (hit : ℝ)
    (hNext : next ⊆ current)
    (hMeas : MeasurableSet (current \ next))
    (hEscape : hit * P.real current ≤ P.real (current \ next)) :
    P.real next ≤ (1 - hit) * P.real current := by
  have hDisjoint : Disjoint next (current \ next) := by
    apply Set.disjoint_left.mpr
    intro ω hIn hDiff
    exact hDiff.2 hIn
  exact hazard_step P current next (current \ next) hit
    hNext Set.sdiff_subset hDisjoint hMeas hEscape

theorem prime_ratio_tail :
    ((799 : ℝ) / 800)^(2^17) ≤ (1 : ℝ) / 2^192 := by
  have hNat := prime_search_131072
  unfold MeetsFailureBound at hNat
  have hReal : (799 : ℝ)^(2^17) * 2^192 ≤
      (800 : ℝ)^(2^17) := by exact_mod_cast hNat
  rw [div_pow]
  apply (div_le_iff₀ (by positivity)).mpr
  rw [show (1 : ℝ) / 2^192 * (800 : ℝ)^(2^17) =
    (800 : ℝ)^(2^17) / 2^192 by ring]
  exact (le_div_iff₀ (by positivity)).mpr hReal

theorem pair_ratio_tail :
    ((5 : ℝ) / 8)^256 ≤ (1 : ℝ) / 2^160 := by
  have hNat := pair_search_256
  unfold MeetsFailureBound at hNat
  have hReal : (5 : ℝ)^256 * 2^160 ≤ (8 : ℝ)^256 := by
    exact_mod_cast hNat
  rw [div_pow]
  apply (div_le_iff₀ (by positivity)).mpr
  rw [show (1 : ℝ) / 2^160 * (8 : ℝ)^256 =
    (8 : ℝ)^256 / 2^160 by ring]
  exact (le_div_iff₀ (by positivity)).mpr hReal

def primeFailurePrefix {Ω : Type*}
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex) (count : Nat) : Set Ω :=
  {ω | ∀ candidate : CandidateIndex, candidate.val < count →
    ∃ trial, table ω round side candidate = some trial ∧
      trial.1 ∉ primeCores}

def primeHitAt {Ω : Type*}
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex)
    (k : Nat) (hk : k < 2^17) : Set Ω :=
  {ω | ω ∈ primeFailurePrefix table round side k ∧
    ∃ trial, table ω round side ⟨k, hk⟩ = some trial ∧
      trial.1 ∈ primeCores}

def primeEscapeAt {Ω : Type*}
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex) (k : Nat) : Set Ω :=
  primeFailurePrefix table round side k \
    primeFailurePrefix table round side (k + 1)

theorem prime_step_from_escape
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex)
    (k : Nat) (_hk : k < 2^17)
    (hMeas : MeasurableSet (primeEscapeAt table round side k))
    (hEscape : ((1 : ℝ) / 800) *
      P.real (primeFailurePrefix table round side k) ≤
        P.real (primeEscapeAt table round side k)) :
    P.real (primeFailurePrefix table round side (k + 1)) ≤
      ((799 : ℝ) / 800) *
        P.real (primeFailurePrefix table round side k) := by
  have hNext : primeFailurePrefix table round side (k + 1) ⊆
      primeFailurePrefix table round side k := by
    intro ω h candidate hc
    exact h candidate (by omega)
  have hBound := escape_step P
    (primeFailurePrefix table round side k)
    (primeFailurePrefix table round side (k + 1))
    ((1 : ℝ) / 800) hNext hMeas hEscape
  have hRatio : (1 : ℝ) - 1 / 800 = 799 / 800 := by norm_num
  simpa only [primeEscapeAt, hRatio] using hBound

theorem prime_step_from_hit
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex)
    (k : Nat) (hk : k < 2^17)
    (hMeas : MeasurableSet (primeHitAt table round side k hk))
    (hHit : ((1 : ℝ) / 800) *
      P.real (primeFailurePrefix table round side k) ≤
        P.real (primeHitAt table round side k hk)) :
    P.real (primeFailurePrefix table round side (k + 1)) ≤
      ((799 : ℝ) / 800) *
        P.real (primeFailurePrefix table round side k) := by
  have hNext : primeFailurePrefix table round side (k + 1) ⊆
      primeFailurePrefix table round side k := by
    intro ω h candidate hc
    exact h candidate (by omega)
  have hSuccess : primeHitAt table round side k hk ⊆
      primeFailurePrefix table round side k := by
    intro ω h
    exact h.1
  have hDisjoint : Disjoint
      (primeFailurePrefix table round side (k + 1))
      (primeHitAt table round side k hk) := by
    apply Set.disjoint_left.mpr
    intro ω hNext' hSuccess'
    obtain ⟨first, hFirst, hNotPrime⟩ :=
      hNext' ⟨k, hk⟩ (by simp)
    obtain ⟨second, hSecond, hPrime⟩ := hSuccess'.2
    have hEqual : first = second :=
      Option.some.inj (hFirst.symm.trans hSecond)
    subst second
    exact hNotPrime hPrime
  have hBound := hazard_step P
    (primeFailurePrefix table round side k)
    (primeFailurePrefix table round side (k + 1))
    (primeHitAt table round side k hk)
    ((1 : ℝ) / 800) hNext hSuccess hDisjoint hMeas hHit
  have hRatio : (1 : ℝ) - 1 / 800 = 799 / 800 := by norm_num
  simpa only [hRatio] using hBound

theorem prime_prefix_zero {Ω : Type*}
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex) :
    primeFailurePrefix table round side 0 = Set.univ := by
  ext ω
  simp [primeFailurePrefix]

theorem prime_prefix_full {Ω : Type*}
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex) :
    primeFailurePrefix table round side (2^17) =
      {ω | exhaustedAt (table ω) round side} := by
  ext ω
  constructor
  · intro h candidate
    exact h candidate candidate.isLt
  · intro h candidate _
    exact h candidate

theorem prime_slot_from_fresh_step
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (round : RoundIndex) (side : SideIndex)
    (hStep : ∀ k < 2^17,
      P.real (primeFailurePrefix table round side (k + 1)) ≤
        ((799 : ℝ) / 800) *
          P.real (primeFailurePrefix table round side k)) :
    P.real {ω | exhaustedAt (table ω) round side} ≤
      (1 : ℝ) / 2^192 := by
  rw [← prime_prefix_full]
  exact le_trans
    (adaptive_prefix_tail P (primeFailurePrefix table round side)
      (2^17) ((799 : ℝ) / 800) (by positivity)
      (prime_prefix_zero table round side) hStep)
    prime_ratio_tail

def pairRejectedAt {Ω : Type*} {cap : Nat}
    (table : Ω → TrialTable cap)
    (ω : Ω) (round : RoundIndex) : Prop :=
  ∃ pair,
    observedPairTrial
      (List.ofFn (fun candidate : Fin cap =>
        table ω round ⟨0, by decide⟩ candidate))
      (List.ofFn (fun candidate : Fin cap =>
        table ω round ⟨1, by decide⟩ candidate)) = some pair ∧
      pairGood pair = false

def pairFailurePrefix {Ω : Type*} {cap : Nat}
    (table : Ω → TrialTable cap) (count : Nat) : Set Ω :=
  {ω | ∀ round : RoundIndex, round.val < count →
    pairRejectedAt table ω round}

def pairEscapeAt {Ω : Type*} {cap : Nat}
    (table : Ω → TrialTable cap) (k : Nat) : Set Ω :=
  pairFailurePrefix table k \ pairFailurePrefix table (k + 1)

theorem pair_step_from_escape
    {Ω : Type*} {cap : Nat} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable cap)
    (k : Nat) (_hk : k < 256)
    (hMeas : MeasurableSet (pairEscapeAt table k))
    (hEscape : ((3 : ℝ) / 8) * P.real (pairFailurePrefix table k) ≤
      P.real (pairEscapeAt table k)) :
    P.real (pairFailurePrefix table (k + 1)) ≤
      ((5 : ℝ) / 8) * P.real (pairFailurePrefix table k) := by
  have hNext : pairFailurePrefix table (k + 1) ⊆
      pairFailurePrefix table k := by
    intro ω h round hr
    exact h round (by omega)
  have hBound := escape_step P
    (pairFailurePrefix table k) (pairFailurePrefix table (k + 1))
    ((3 : ℝ) / 8) hNext hMeas hEscape
  have hRatio : (1 : ℝ) - 3 / 8 = 5 / 8 := by norm_num
  simpa only [pairEscapeAt, hRatio] using hBound

def pairHitAt {Ω : Type*} {cap : Nat}
    (table : Ω → TrialTable cap)
    (k : Nat) (hk : k < 256) : Set Ω :=
  {ω | ω ∈ pairFailurePrefix table k ∧
    ∃ pair,
      observedPairTrial
        (List.ofFn (fun candidate : Fin cap =>
          table ω ⟨k, hk⟩ ⟨0, by decide⟩ candidate))
        (List.ofFn (fun candidate : Fin cap =>
          table ω ⟨k, hk⟩ ⟨1, by decide⟩ candidate)) = some pair ∧
      pairGood pair = true}

theorem pair_step_from_hit
    {Ω : Type*} {cap : Nat} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable cap)
    (k : Nat) (hk : k < 256)
    (hMeas : MeasurableSet (pairHitAt table k hk))
    (hHit : ((3 : ℝ) / 8) * P.real (pairFailurePrefix table k) ≤
      P.real (pairHitAt table k hk)) :
    P.real (pairFailurePrefix table (k + 1)) ≤
      ((5 : ℝ) / 8) * P.real (pairFailurePrefix table k) := by
  have hNext : pairFailurePrefix table (k + 1) ⊆
      pairFailurePrefix table k := by
    intro ω h round hr
    exact h round (by omega)
  have hSuccess : pairHitAt table k hk ⊆
      pairFailurePrefix table k := by
    intro ω h
    exact h.1
  have hDisjoint : Disjoint
      (pairFailurePrefix table (k + 1))
      (pairHitAt table k hk) := by
    apply Set.disjoint_left.mpr
    intro ω hNext' hSuccess'
    obtain ⟨first, hFirst, hRejected⟩ :=
      hNext' ⟨k, hk⟩ (by simp)
    obtain ⟨second, hSecond, hAccepted⟩ := hSuccess'.2
    have hEqual : first = second :=
      Option.some.inj (hFirst.symm.trans hSecond)
    subst second
    simp [hRejected] at hAccepted
  have hBound := hazard_step P
    (pairFailurePrefix table k)
    (pairFailurePrefix table (k + 1))
    (pairHitAt table k hk)
    ((3 : ℝ) / 8) hNext hSuccess hDisjoint hMeas hHit
  have hRatio : (1 : ℝ) - 3 / 8 = 5 / 8 := by norm_num
  simpa only [hRatio] using hBound

theorem pair_prefix_zero {Ω : Type*} {cap : Nat}
    (table : Ω → TrialTable cap) :
    pairFailurePrefix table 0 = Set.univ := by
  ext ω
  simp [pairFailurePrefix]

theorem clean_pair_exhaustion_covered {Ω : Type*} {cap : Nat}
    (table : Ω → TrialTable cap) :
    {ω | CleanPairExhaustion (scheduledRounds (table ω))} ⊆
      pairFailurePrefix table 256 := by
  intro ω hClean round _
  have hRound :
      (List.ofFn (fun candidate : Fin cap =>
          table ω round ⟨0, by decide⟩ candidate),
       List.ofFn (fun candidate : Fin cap =>
          table ω round ⟨1, by decide⟩ candidate)) ∈
        scheduledRounds (table ω) :=
    List.mem_ofFn.mpr ⟨round, rfl⟩
  exact hClean.2.2 _ hRound

theorem pair_tail_from_fresh_step
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (hStep : ∀ k < 256,
      P.real (pairFailurePrefix table (k + 1)) ≤
        ((5 : ℝ) / 8) * P.real (pairFailurePrefix table k)) :
    P.real {ω | CleanPairExhaustion (scheduledRounds (table ω))} ≤
      (1 : ℝ) / 2^160 := by
  calc
    P.real {ω | CleanPairExhaustion (scheduledRounds (table ω))} ≤
        P.real (pairFailurePrefix table 256) :=
      measureReal_mono (clean_pair_exhaustion_covered table)
    _ ≤ ((5 : ℝ) / 8)^256 :=
      adaptive_prefix_tail P (pairFailurePrefix table) 256
        ((5 : ℝ) / 8) (by positivity)
        (pair_prefix_zero table) hStep
    _ ≤ (1 : ℝ) / 2^160 := pair_ratio_tail

/-- The configured RSA guarantee from source-shaped conditional fresh-draw
steps. The remaining premises precisely identify what must be transferred
from the OS entropy contract and the Miller–Rabin witness law. -/
theorem scheduled_failure_from_fresh_steps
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
    (hPrimeStep : ∀ round side k, k < 2^17 →
      P.real (primeFailurePrefix table round side (k + 1)) ≤
        ((799 : ℝ) / 800) *
          P.real (primeFailurePrefix table round side k))
    (hCandidateCall : ∀ round side candidate call,
      P.real {ω | candidateFault ω round side candidate call} ≤
        (1 : ℝ) / 2^256)
    (hRecheckCall : ∀ round side call,
      P.real {ω | recheckFault ω round side call} ≤
        (1 : ℝ) / 2^256)
    (hPairStep : ∀ k < 256,
      P.real (pairFailurePrefix table (k + 1)) ≤
        ((5 : ℝ) / 8) * P.real (pairFailurePrefix table k)) :
    P.real ({ω | TotalFailure (scheduledRounds (table ω))} ∪
      recheckAbort) < (1 : ℝ) / 2^128 := by
  exact Cryptopals.Rsa39SamplerCallSchedule.scheduled_failure_from_calls
    P table recheckAbort candidateFault recheckFault
    hCandidateCause hRecheckCause hMrSlot
    (fun round side =>
      prime_slot_from_fresh_step P table round side
        (hPrimeStep round side))
    hCandidateCall hRecheckCall
    (pair_tail_from_fresh_step P table hPairStep)

/-- The public failure bound stated directly in terms of conditional escape
masses for the adaptive prime and pair scans. Escapes include successful
hits and sampler aborts; the latter are budgeted separately. Each premise
concerns an actual source-shaped prefix. -/
theorem scheduled_failure_from_conditional_escapes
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
    (hPrimeMeas : ∀ round side k (_hk : k < 2^17),
      MeasurableSet (primeEscapeAt table round side k))
    (hPrimeEscape : ∀ round side k (_hk : k < 2^17),
      ((1 : ℝ) / 800) *
        P.real (primeFailurePrefix table round side k) ≤
          P.real (primeEscapeAt table round side k))
    (hCandidateCall : ∀ round side candidate call,
      P.real {ω | candidateFault ω round side candidate call} ≤
        (1 : ℝ) / 2^256)
    (hRecheckCall : ∀ round side call,
      P.real {ω | recheckFault ω round side call} ≤
        (1 : ℝ) / 2^256)
    (hPairMeas : ∀ k (_hk : k < 256),
      MeasurableSet (pairEscapeAt table k))
    (hPairEscape : ∀ k (_hk : k < 256),
      ((3 : ℝ) / 8) * P.real (pairFailurePrefix table k) ≤
        P.real (pairEscapeAt table k)) :
    P.real ({ω | TotalFailure (scheduledRounds (table ω))} ∪
      recheckAbort) < (1 : ℝ) / 2^128 := by
  exact scheduled_failure_from_fresh_steps
    P table recheckAbort candidateFault recheckFault
    hCandidateCause hRecheckCause hMrSlot
    (fun round side k hk =>
      prime_step_from_escape P table round side k hk
        (hPrimeMeas round side k hk)
        (hPrimeEscape round side k hk))
    hCandidateCall hRecheckCall
    (fun k hk =>
      pair_step_from_escape P table k hk
        (hPairMeas k hk) (hPairEscape k hk))

end Cryptopals.Rsa39AdaptiveTail
