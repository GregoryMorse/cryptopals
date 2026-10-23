import RC4HostMargin56
import RC4FixedTableGuard56
import RC4MomentCalibrationDecision

set_option autoImplicit false
set_option maxRecDepth 4096

/-! Whole-cookie release from actual histogram folds and integer margins.
Calibration rejection, any wrong byte, and absent release are one event.
The total probability theorem takes H_RC4 as an explicit premise. -/
namespace Cryptopals.RC4HostResult56

open MeasureTheory ProbabilityTheory
open RC4ReferenceHostSelector RC4HostMargin56

noncomputable section

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key
abbrev Cookie := Fin 30 → Byte
abbrev Runs := Fin 16 → Fin RC4ScoreMomentAttack.samples → Key

def reference (position : Fin 30) : Byte → Nat :=
  RC4ReferenceNearHostJoint.selectedCount RC4ReferenceHostRecovery.useZ16 position

def counts (runs : Runs) (cookie : Cookie) (position : Fin 30) : Byte → Nat :=
  RC4ReferenceHistogramLoop.tally
    (RC4ReferenceHistogramLoop.ciphertextObservations runs cookie position)

theorem counts_eq_model (runs : Runs) (cookie : Cookie) (position : Fin 30) :
    counts runs cookie position = RC4ReferenceAlignment.ciphertextCounts runs cookie position :=
  RC4ReferenceHistogramLoop.tally_ciphertext_eq_alignment runs cookie position

def selected (runs : Runs) (cookie : Cookie) : Cookie :=
  fun position => manualWinner (counts runs cookie position) (reference position)

theorem selected_eq_model (runs : Runs) (cookie : Cookie) :
    selected runs cookie = RC4ReferenceHostRecovery.selected runs cookie := by
  funext position
  simp only [selected, manual_winner_eq_model, counts_eq_model, reference,
    RC4ReferenceHostRecovery.selected]

def accepted (runs : Runs) (cookie : Cookie) : Prop :=
  ∀ position : Fin 30,
    2 * (RC4ScoreMomentAttack.samples : Int) * 8193 <
      margin (counts runs cookie position) (reference position) (selected runs cookie position)

def recover (runs : Runs) (cookie : Cookie) : Option Cookie := by
  classical
  exact if RC4ReferenceObservableGuard.hostGuardBool RC4FixedTableGuard56.rows = true ∧ accepted runs cookie
    then some (selected runs cookie) else none

theorem recover_eq_correct_iff (runs : Runs) (cookie : Cookie) :
    recover runs cookie = some cookie ↔
      ∀ position : Fin 30,
        selected runs cookie position = cookie position ∧
          RC4ReferenceHostDecision.certificate (counts runs cookie position)
            (reference position) RC4ScoreMomentAttack.samples (selected runs cookie position) := by
  unfold recover
  by_cases passing : accepted runs cookie
  · rw [ite_eq_left ⟨RC4FixedTableGuard56.fixed_table_host_guard, passing⟩, Option.some.injEq]
    constructor
    · intro same position
      exact ⟨congrFun same position, (margin_guard_iff_certificate _ _ _ _).mp (passing position)⟩
    · intro good
      exact funext (fun position => (good position).1)
  · rw [ite_eq_right (by intro good; exact passing good.2)]
    constructor
    · intro impossible
      cases impossible
    · intro good
      exfalso
      apply passing
      intro position
      exact (margin_guard_iff_certificate _ _ _ _).mpr (good position).2

theorem recover_failure_iff {Attack : Type*} (runs : Attack → Runs) (cookie : Cookie) (outcome : Attack) :
    recover (runs outcome) cookie ≠ some cookie ↔
      RC4ScoreMomentReference.recoveryFailed runs cookie outcome := by
  rw [ne_eq, recover_eq_correct_iff]
  simp only [selected_eq_model, counts_eq_model, RC4ScoreMomentReference.recoveryFailed,
    RC4ReferenceAlignment.ciphertext_counts_eq_shifted,
    RC4ReferenceAlignment.keystreamCounts, reference]
  simp only [not_forall, not_and_or]

def finish {n : Nat} (calibration : Fin n → Key) (runs : Runs) (cookie : Cookie) : Option Cookie := by
  classical
  exact if RC4MomentCalibrationDecision.qualified calibration then recover runs cookie else none

theorem finish_failure_iff {n : Nat} {Attack : Type*} (calibration : Fin n → Key)
    (runs : Attack → Runs) (cookie : Cookie) (outcome : Attack) :
    finish calibration (runs outcome) cookie ≠ some cookie ↔
      ¬RC4MomentCalibrationDecision.qualified calibration ∨
        RC4ScoreMomentReference.recoveryFailed runs cookie outcome := by
  by_cases qualified : RC4MomentCalibrationDecision.qualified calibration
  · simp only [finish, qualified, ite_true, not_true_eq_false, false_or, recover_failure_iff]
  · simp [finish, qualified]

/-- Exact physical-query budget for the minimum operational calibration
and sixteen attack alignments. The cached 2^39 evidence run is separate. -/
theorem minimum_query_budget :
    RC4ScoreMomentTotalTail.minimumSamples + 16 * RC4ScoreMomentAttack.samples = 69958857600 := by
  norm_num [RC4ScoreMomentTotalTail.minimumSamples, RC4ScoreMomentAttack.samples]

theorem minimum_query_counter_safe :
    RC4ScoreMomentTotalTail.minimumSamples + 16 * RC4ScoreMomentAttack.samples < 2^63 := by
  rw [minimum_query_budget]
  norm_num

/-- Source-shaped whole-cookie wrong OR no-release bound. Calibration
rejection is included. No empirical pass discharges the explicit H_RC4. -/
theorem conditional_finish_failure_130_tripled
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    {n : Nat} (keys : Fin n → Reference → Key) (budget : RC4ScoreMomentTotalTail.minimumSamples ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card Key : ℝ))
    (runs : Attack → Runs) (cookie : Cookie)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card Key : ℝ))
    (hypothesis : RC4ScoreMomentTotal.H_RC4) :
    RC4AffinityJoint.eventMass (fun pair : Reference × Attack => μR.real {pair.1} * μA.real {pair.2})
      (fun pair => finish (fun i => keys i pair.1) (runs pair.2) cookie ≠ some cookie) ≤
        3 * (1/2 : ℝ)^130 := by
  simpa only [finish_failure_iff, RC4MomentCalibrationDecision.qualified_iff_model _ budget] using
    RC4ScoreMomentTotal.conditional_total_wrong_or_rejected_130_tripled μR μA keys budget
      calibrationIndependent calibrationMeasurable calibrationUniform runs cookie
      attackIndependent attackMeasurable attackUniform hypothesis

theorem conditional_finish_failure_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    {n : Nat} (keys : Fin n → Reference → Key) (budget : RC4ScoreMomentTotalTail.minimumSamples ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card Key : ℝ))
    (runs : Attack → Runs) (cookie : Cookie)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card Key : ℝ))
    (hypothesis : RC4ScoreMomentTotal.H_RC4) :
    RC4AffinityJoint.eventMass (fun pair : Reference × Attack => μR.real {pair.1} * μA.real {pair.2})
      (fun pair => finish (fun i => keys i pair.1) (runs pair.2) cookie ≠ some cookie) ≤
        (1/2 : ℝ)^128 := by
  exact (conditional_finish_failure_130_tripled μR μA keys budget calibrationIndependent
    calibrationMeasurable calibrationUniform runs cookie attackIndependent attackMeasurable
    attackUniform hypothesis).trans (by norm_num)

end
end Cryptopals.RC4HostResult56
