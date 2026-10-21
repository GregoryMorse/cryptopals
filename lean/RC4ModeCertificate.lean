import RC4ModeHost

/-! Exact integer runner-up and margin guards used by the Python/C# RC4
    mode estimator. The 32 histograms all have the same planned sample count
    in the modeled 17-run attack. -/
namespace Cryptopals.RC4ModeCertificate

open Cryptopals.RC4ModeHost
open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def runnerUp (counts : Histogram) : Nat :=
  ((Finset.univ.filter fun value : Byte =>
    value ≠ RC4Estimator.winner counts).sup counts)

def margin (counts : Histogram) : Nat :=
  counts (RC4Estimator.winner counts) - runnerUp counts

theorem rival_le_runner_up (counts : Histogram) (rival : Byte)
    (different : rival ≠ RC4Estimator.winner counts) :
    counts rival ≤ runnerUp counts := by
  unfold runnerUp
  exact Finset.le_sup (Finset.mem_filter.mpr
    ⟨Finset.mem_univ rival, different⟩)

theorem runner_up_le_winner (counts : Histogram) :
    runnerUp counts ≤ counts (RC4Estimator.winner counts) := by
  unfold runnerUp
  apply Finset.sup_le
  intro rival _
  exact RC4Estimator.winner_max counts rival

theorem all_rivals_margin_iff_runner_up
    (counts : Histogram) (planned : Nat) :
    (∀ rival ≠ RC4Estimator.winner counts,
      counts rival + planned ≤ counts (RC4Estimator.winner counts)) ↔
      runnerUp counts + planned ≤
        counts (RC4Estimator.winner counts) := by
  constructor
  · intro all_rivals
    let other : Byte :=
      if RC4Estimator.winner counts = 0 then 1 else 0
    have other_ne : other ≠ RC4Estimator.winner counts := by
      dsimp [other]
      by_cases h : RC4Estimator.winner counts = 0
      · simp [h]
      · simp only [ite_eq_right h]
        exact Ne.symm h
    have planned_le : planned ≤ counts (RC4Estimator.winner counts) := by
      have h := all_rivals other other_ne
      omega
    have sup_le : runnerUp counts ≤
        counts (RC4Estimator.winner counts) - planned := by
      unfold runnerUp
      apply Finset.sup_le
      intro rival member
      have different := (Finset.mem_filter.mp member).2
      have h := all_rivals rival different
      omega
    omega
  · intro h rival different
    have le_runner := rival_le_runner_up counts rival different
    omega

theorem certificate_iff_runner_up
    (counts : Fin 32 → Histogram) (planned : Nat) :
    RC4Estimator.certificate counts planned ↔
      ∀ slot, runnerUp (counts slot) + planned ≤
        counts slot (RC4Estimator.winner (counts slot)) := by
  unfold RC4Estimator.certificate
  exact forall_congr' fun slot =>
    all_rivals_margin_iff_runner_up (counts slot) planned

def hostModeGuard (counts : Histogram) (planned : Nat) : Prop :=
  let n := ∑ value : Byte, counts value
  let observed := margin counts
  0 < observed ∧ 2 * n * 150 ≤ observed ^ 2 ∧ planned ≤ observed

def hostCertificate (counts : Fin 32 → Histogram) (planned : Nat) : Prop :=
  ∀ slot, hostModeGuard (counts slot) planned

/-- This is the host's `129 + ceil(log₂(32×256×255))` exponent. -/
theorem host_comparison_exponent :
    129 + Nat.log2 (32 * 256 * 255 - 1) + 1 = 150 := by decide

theorem planned_le_observed_iff
    (counts : Histogram) (planned : Nat) :
    planned ≤ margin counts ↔
      runnerUp counts + planned ≤
        counts (RC4Estimator.winner counts) := by
  have upper := runner_up_le_winner counts
  unfold margin
  omega

/-- At the chosen sample budget, the host's squared Hoeffding-margin
    guard is automatic exactly when its planned fixed margin passes.
    Histogram totals supply the `samples` value read by Python and C#. -/
theorem host_certificate_iff_fixed_margin
    (counts : Fin 32 → Histogram) (n planned : Nat)
    (totals : ∀ slot, (∑ value : Byte, counts slot value) = n)
    (planned_positive : 0 < planned)
    (budget : 2 * n * 150 ≤ planned ^ 2) :
    hostCertificate counts planned ↔
      RC4Estimator.certificate counts planned := by
  rw [certificate_iff_runner_up]
  constructor
  · intro accepted slot
    have h := accepted slot
    dsimp [hostModeGuard] at h
    exact (planned_le_observed_iff (counts slot) planned).mp h.2.2
  · intro fixed slot
    have observed_ge :=
      (planned_le_observed_iff (counts slot) planned).mpr (fixed slot)
    have observed_positive : 0 < margin (counts slot) := by omega
    have observed_budget : 2 * n * 150 ≤ margin (counts slot) ^ 2 := by
      nlinarith
    dsimp [hostModeGuard]
    rw [totals slot]
    exact ⟨observed_positive, observed_budget, observed_ge⟩

theorem modeled_counts_total {n : Nat}
    (runs : Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (slot : Fin 32) :
    (∑ value : Byte, modeledCounts runs cookie slot value) = n := by
  cases index_eq : histogramIndex slot with
  | inl position =>
      have counts_eq : modeledCounts runs cookie slot =
          RC4SampleHist.cookieCipherCounts runs cookie position := by
        funext value
        simp [modeledCounts, index_eq]
      rw [counts_eq]
      exact RC4SampleHist.histogram_sum _
  | inr calibration =>
      have counts_eq : modeledCounts runs cookie slot =
          RC4SampleHist.calibrationCounts runs calibration := by
        funext value
        simp [modeledCounts, index_eq]
      rw [counts_eq]
      exact RC4SampleHist.calibration_counts_sum runs calibration

private theorem reference_planned_margin_guard :
    let n := RC4Budget.sampleBudget 2608348203
      RC4ReferenceCounts.sampleCount 150
    let planned := n * 2608348203 /
      (2 * RC4ReferenceCounts.sampleCount)
    0 < planned ∧ 2 * n * 150 ≤ planned ^ 2 := by
  intro n planned
  have budget := RC4Budget.sampleBudget_margins
    2608348203 RC4ReferenceCounts.sampleCount 150
    (by decide) (by decide)
  change 2 * planned * RC4ReferenceCounts.sampleCount ≤
      n * 2608348203 ∧ 2 * n * 150 ≤ planned ^ 2 at budget
  have n_positive : 0 < n := by
    dsimp [n, RC4Budget.sampleBudget]
    exact Nat.succ_pos _
  have planned_positive : 0 < planned := by
    by_contra not_positive
    have zero : planned = 0 := Nat.eq_zero_of_not_pos not_positive
    rw [zero] at budget
    omega
  exact ⟨planned_positive, budget.2⟩

theorem modeled_host_certificate_iff_fixed_margin
    {n : Nat} (runs : Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (count : n = RC4Budget.sampleBudget 2608348203
      RC4ReferenceCounts.sampleCount 150) :
    hostCertificate (modeledCounts runs cookie)
        (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount)) ↔
      RC4Estimator.certificate (modeledCounts runs cookie)
        (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount)) := by
  subst n
  have guard := reference_planned_margin_guard
  exact host_certificate_iff_fixed_margin
    (modeledCounts runs cookie)
    (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150)
    (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
      2608348203 / (2 * RC4ReferenceCounts.sampleCount))
    (modeled_counts_total runs cookie) guard.1 guard.2

def hostCertificateBool (counts : Fin 32 → Histogram)
    (planned : Nat) : Bool := by
  letI : DecidablePred (fun slot : Fin 32 =>
      hostModeGuard (counts slot) planned) := by
    intro slot
    unfold hostModeGuard
    infer_instance
  letI : Decidable (hostCertificate counts planned) := by
    unfold hostCertificate
    exact Fintype.decidableForallFintype
  exact decide (hostCertificate counts planned)

theorem host_certificate_bool_true_iff
    (counts : Fin 32 → Histogram) (planned : Nat) :
    hostCertificateBool counts planned = true ↔
      hostCertificate counts planned := by
  unfold hostCertificateBool
  simp only [decide_eq_true_eq]

theorem modeled_host_bool_eq_fixed_bool
    {n : Nat} (runs : Fin 17 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (count : n = RC4Budget.sampleBudget 2608348203
      RC4ReferenceCounts.sampleCount 150) :
    hostCertificateBool (modeledCounts runs cookie)
        (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount)) =
      RC4Estimator.certificateBool (modeledCounts runs cookie)
        (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount)) := by
  have iff := modeled_host_certificate_iff_fixed_margin runs cookie count
  have host_iff := host_certificate_bool_true_iff
    (modeledCounts runs cookie)
    (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount))
  have fixed_iff := RC4Estimator.certificateBool_eq_true_iff
    (modeledCounts runs cookie)
    (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount))
  have agree := (host_iff.trans iff).trans fixed_iff.symm
  cases host_value : hostCertificateBool (modeledCounts runs cookie)
      (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount)) with
  | false =>
      cases fixed_value : RC4Estimator.certificateBool
          (modeledCounts runs cookie)
          (n * 2608348203 / (2 * RC4ReferenceCounts.sampleCount)) with
      | false => rfl
      | true =>
          have impossible := agree.mpr fixed_value
          simp [host_value] at impossible
  | true =>
      have fixed_true := agree.mp host_value
      rw [fixed_true]

def calibrationSlot (index : Fin 2) : Fin 32 :=
  if index = 0 then ⟨30, by decide⟩ else ⟨31, by decide⟩

theorem target_calibration_slot (cookie : Fin 30 → Byte) (index : Fin 2) :
    target cookie (calibrationSlot index) =
      RC4ReferenceCalibration.modeByte index := by
  fin_cases index <;> rfl

/-- This uses the *measured* calibration winner, as the Python and C#
    `RecoverFromModes` routes do. -/
def calibratedRecoveredCookie (counts : Fin 32 → Histogram) :
    Fin 30 → Byte :=
  fun position =>
    RC4Estimator.winner (counts (cookieSlot position)) ^^^
      RC4Estimator.winner
        (counts (calibrationSlot (RC4SampleHist.alignment position)))

theorem calibrated_recovery_of_all_target_modes
    (counts : Fin 32 → Histogram) (cookie : Fin 30 → Byte)
    (all_correct : ∀ slot,
      RC4Estimator.winner (counts slot) = target cookie slot) :
    calibratedRecoveredCookie counts = cookie := by
  have recovered_eq : calibratedRecoveredCookie counts =
      recoveredCookie counts := by
    funext position
    unfold calibratedRecoveredCookie recoveredCookie
    rw [all_correct (calibrationSlot (RC4SampleHist.alignment position)),
      target_calibration_slot]
  rw [recovered_eq]
  exact recovered_cookie_of_all_target_modes counts cookie all_correct

def hostOutput (counts : Fin 32 → Histogram) (planned : Nat) :
    Option (Fin 30 → Byte) :=
  if hostCertificateBool counts planned then
    some (calibratedRecoveredCookie counts)
  else none

theorem host_output_correct_of_all_target_modes
    (counts : Fin 32 → Histogram) (cookie : Fin 30 → Byte)
    (planned : Nat)
    (certified : hostCertificateBool counts planned = true)
    (all_correct : ∀ slot,
      RC4Estimator.winner (counts slot) = target cookie slot) :
    hostOutput counts planned = some cookie := by
  simp [hostOutput, certified,
    calibrated_recovery_of_all_target_modes counts cookie all_correct]

/-- The Python/C# style runner-up and squared-margin acceptance guard
    inherits the modeled wrong-cookie-or-no-certificate bound. This theorem
    is about the exact Lean host layout and assumes the actual RC4 gap. -/
theorem host_guard_cookie_total_failure_128
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (runs : Ω → Fin 17 → Fin
      (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150) →
      RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (separated : RC4ReferenceCalibration.referenceSeparated
      RC4ReferenceCalibration.uniformKeyPopulation)
    (run_independent : ∀ run,
      ProbabilityTheory.iIndepFun (RC4SampledRecovery.runKey runs run) μ)
    (run_measurable : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      Measurable (RC4SampledRecovery.runKey runs run i))
    (run_uniform : ∀ run, ∀ i <
        RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150,
      ∀ key : RC4Core.Key,
      μ.real {outcome |
        RC4SampledRecovery.runKey runs run i outcome = key} =
          1 / (Fintype.card RC4Core.Key : ℝ)) :
    μ.real {outcome |
      hostOutput (modeledCounts (runs outcome) cookie)
        (RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
          2608348203 / (2 * RC4ReferenceCounts.sampleCount)) ≠ some cookie} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  have h := RC4ModeHost.modeled_17_run_mode_failure_128 μ runs cookie
    separated run_independent run_measurable run_uniform
  exact (measureReal_mono (by
    intro outcome failed
    let counts := modeledCounts (runs outcome) cookie
    let planned :=
      RC4Budget.sampleBudget 2608348203 RC4ReferenceCounts.sampleCount 150 *
        2608348203 / (2 * RC4ReferenceCounts.sampleCount)
    have same := modeled_host_bool_eq_fixed_bool (runs outcome) cookie rfl
    by_cases certified : hostCertificateBool counts planned = true
    · right
      have fixed_cert : RC4Estimator.certificateBool counts planned = true := by
        rw [← same]
        exact certified
      refine ⟨fixed_cert, ?_⟩
      by_contra no_wrong
      have all_correct (slot : Fin 32) :
          RC4Estimator.winner (counts slot) = target cookie slot := by
        by_contra different
        exact no_wrong ⟨slot, different⟩
      exact failed (host_output_correct_of_all_target_modes
        counts cookie planned certified all_correct)
    · left
      have rejected : hostCertificateBool counts planned = false := by
        cases hvalue : hostCertificateBool counts planned <;> simp_all
      rw [← same]
      exact rejected)
    (by finiteness)).trans h

end Cryptopals.RC4ModeCertificate
