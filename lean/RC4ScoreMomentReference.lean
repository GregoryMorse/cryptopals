import RC4ScoreMomentAttack

/-! Instantiate the rational weights and guards for the pinned reference.
The keyspace-average inequality remains a hypothesis, not a proved RC4 bias.
-/
namespace Cryptopals.RC4ScoreMomentReference

open RC4AffinityJoint RC4ScoreMoment RC4ScoreMomentJoint
open Classical
open MeasureTheory ProbabilityTheory

noncomputable section

abbrev Byte := Fin 256

def counts (position : Fin 2) : Byte → Nat :=
  if position = 0 then RC4ReferenceCounts.z16Count else RC4ReferenceCounts.z32Count

def weights (position : Fin 2) (rival : Fin 255) (value : Byte) : Int :=
  roundedWeight (counts position (value ^^^ Fin.succ rival)) (counts position value)

def normalizedWeights (position : Fin 2) (rival : Fin 255) (value : Byte) : ℝ :=
  (weights position rival value : ℝ)/(2 : ℝ)^64

theorem counts_interval (position : Fin 2) (value : Byte) :
    137000000000 ≤ counts position value ∧ counts position value ≤ 143000000000 := by
  by_cases h : position = 0
  · simp only [counts, h, ↓reduceIte]
    exact ⟨(by decide : 137000000000 ≤ 137266888856).trans (RC4ReferenceCountCaps.z16_min_count value),
      (RC4ReferenceCountCaps.z16_max_count value).trans (by decide : 142334119071 ≤ 143000000000)⟩
  · simp only [counts, h, ↓reduceIte]
    exact ⟨(by decide : 137000000000 ≤ 137301272674).trans (RC4ReferenceCountCaps.z32_min_count value),
      (RC4ReferenceCountCaps.z32_max_count value).trans (by decide : 140732139806 ≤ 143000000000)⟩

theorem bounded_rounded_weight (a b : Nat)
    (aLower : 137000000000 ≤ a) (aUpper : a ≤ 143000000000)
    (bLower : 137000000000 ≤ b) (bUpper : b ≤ 143000000000) :
    |roundedWeight a b| ≤ (2 : Int)^60 := by
  have al : (137000000000 : Int) ≤ a := by exact_mod_cast aLower
  have au : (a : Int) ≤ 143000000000 := by exact_mod_cast aUpper
  have bl : (137000000000 : Int) ≤ b := by exact_mod_cast bLower
  have bu : (b : Int) ≤ 143000000000 := by exact_mod_cast bUpper
  have difference : |(a : Int)-b| ≤ 6000000000 := by rw [abs_le]; constructor <;> linarith
  have sumPositive : (0 : Int) ≤ (a : Int)+3*b := by positivity
  have sumUpper : (a : Int)+3*b ≤ 572000000000 := by linarith
  have product : |((a : Int)-b)*((a : Int)+3*b)| ≤ 3432000000000000000000 := by
    rw [abs_mul, abs_of_nonneg sumPositive]
    exact (mul_le_mul difference sumUpper sumPositive (by norm_num)).trans (by norm_num)
  have denominator : (150152000000000000000000 : Int) ≤ 4*(b : Int)*((a : Int)+b) := by
    have left : (548000000000 : Int) ≤ 4*(b : Int) := by linarith
    have right : (274000000000 : Int) ≤ (a : Int)+b := by linarith
    exact (by norm_num : (150152000000000000000000 : Int) ≤ 548000000000*274000000000).trans
      (mul_le_mul left right (by norm_num) (by positivity))
  have positive : (0 : Int) < 4*(b : Int)*((a : Int)+b) := by linarith
  have top : |(2 : Int)^64*((a : Int)-b)*((a : Int)+3*b)| ≤
      (2 : Int)^60*(4*(b : Int)*((a : Int)+b)) := by
    rw [mul_assoc, abs_mul, abs_of_nonneg (by positivity : (0 : Int) ≤ (2 : Int)^64)]
    nlinarith
  rw [abs_le] at top ⊢
  unfold roundedWeight
  constructor
  · have division := Int.ediv_le_of_le_mul positive (by linarith [top.1] :
        -((2 : Int)^64*((a : Int)-b)*((a : Int)+3*b)) ≤
          (2 : Int)^60*(4*(b : Int)*((a : Int)+b)))
    linarith
  · have division := (Int.le_ediv_iff_mul_le positive).mpr (by linarith [top.2] :
        (-(2 : Int)^60)*(4*(b : Int)*((a : Int)+b)) ≤
          -((2 : Int)^64*((a : Int)-b)*((a : Int)+3*b)))
    linarith

theorem weights_bounded (position : Fin 2) (rival : Fin 255) (value : Byte) :
    |weights position rival value| ≤ (2 : Int)^60 := by
  exact bounded_rounded_weight _ _ (counts_interval _ _).1 (counts_interval _ _).2
    (counts_interval _ _).1 (counts_interval _ _).2

theorem normalized_weights_bounded (position : Fin 2) (rival : Fin 255) (value : Byte) :
    |normalizedWeights position rival value| ≤ 1/16 :=
  integer_weight_range _ (weights_bounded position rival value)

theorem reference_law_ratio (position : Fin 2) (a b : Byte) :
    RC4ScoreMomentAttack.referenceLaw position a / RC4ScoreMomentAttack.referenceLaw position b =
      (counts position a : ℝ)/(counts position b : ℝ) := by
  by_cases h : position = 0 <;>
    simp [RC4ScoreMomentAttack.referenceLaw, counts, h,
      RC4ReferenceRobustMoment.q16, RC4ReferenceRobustMoment.q32,
      RC4ReferenceCounts.sampleCount, div_div_div_cancel_right₀]

theorem normalized_weights_dominate (position : Fin 2) (rival : Fin 255) (value : Byte) :
    Real.sqrt (RC4ScoreMomentAttack.referenceLaw position (value ^^^ Fin.succ rival) /
      RC4ScoreMomentAttack.referenceLaw position value) ≤
        1 + normalizedWeights position rival value := by
  rw [reference_law_ratio]
  exact rounded_weight_dominates _ _
    (lt_of_lt_of_le (by decide : 0 < 137000000000) (counts_interval _ _).1)
    (lt_of_lt_of_le (by decide : 0 < 137000000000) (counts_interval _ _).1)

def allIntegerGuards (sample : Fin 2 → Fin n → Byte) : Prop :=
  ∀ position rival, integerGuard (weights position rival)
    (RC4SampleHist.histogram (sample position)) n position

theorem all_integer_guards_iff (sample : Fin 2 → Fin n → Byte) :
    allIntegerGuards sample ↔ allGuards normalizedWeights n sample := by
  simp only [allIntegerGuards, allGuards, integer_histogram_guard_iff]
  rfl

theorem keyspace_sums_imply_actual_moments
    (exactBounds : ∀ position : Fin 2, ∀ rival : Fin 255,
      (∑ key : RC4Core.Key, weights position rival
        (RC4Core.keyByte key (RC4ReferenceCalibration.outputPosition position))) ≤ -(2 : Int)^170) :
    ∀ position : Fin 2, ∀ rival : Fin 255,
      RC4FixedReference.scoreMoment (RC4ReferenceCalibration.uniformKeyPopulation position)
        (RC4ScoreMomentAttack.referenceLaw position) (Fin.succ rival) ≤ 1-(1/2 : ℝ)^22 := by
  intro position rival
  have moment := integer_key_sum_implies_moment_gap _ (weights position rival) (exactBounds position rival)
  have bound := upper_weights_bound_score_moment
    (RC4ReferenceCalibration.uniformKeyPopulation position)
    (RC4ScoreMomentAttack.referenceLaw position) (normalizedWeights position rival) (Fin.succ rival)
    (fun value => RC4UniformBias.byte_probability_nonnegative _ value)
    (RC4UniformBias.byte_probability_normalized _) (normalized_weights_dominate position rival)
  change mean (RC4ReferenceCalibration.uniformKeyPopulation position)
      (normalizedWeights position rival) ≤ -(1/2 : ℝ)^22 at moment
  exact bound.trans (by linarith)

def recoveryFailed {Attack : Type*}
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte) (outcome : Attack) : Prop :=
  ∃ position : Fin 30,
    RC4ReferenceHostRecovery.selected (runs outcome) cookie position ≠ cookie position ∨
      ¬ RC4ReferenceHostDecision.certificate
        (RC4Likelihood.shifted
          (RC4SampleHist.histogram (RC4ReferenceAlignment.sampleBytes (runs outcome) position))
          (cookie position))
        (RC4ReferenceNearHostJoint.selectedCount RC4ReferenceHostRecovery.useZ16 position)
        RC4ScoreMomentAttack.samples (RC4ReferenceHostRecovery.selected (runs outcome) cookie position)

theorem actual_integer_guard_accepted_failure_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (keys : Fin n → Reference → RC4Core.Key) (budget : 100*2^27 ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ)) :
    eventMass (fun pair : Reference × Attack => μR.real {pair.1}*μA.real {pair.2})
      (fun pair => allIntegerGuards (fun position i => RC4Core.keyByte (keys i pair.1)
        (RC4ReferenceCalibration.outputPosition position)) ∧ recoveryFailed runs cookie pair.2) ≤
          (1/2 : ℝ)^128 := by
  have source := RC4ScoreMomentAttack.accepted_actual_joint_wrong_or_no_certificate_128
    μR μA keys budget calibrationIndependent calibrationMeasurable calibrationUniform
    normalizedWeights normalized_weights_bounded normalized_weights_dominate
    runs cookie attackIndependent attackMeasurable attackUniform
  dsimp only at source
  simpa only [← all_integer_guards_iff, recoveryFailed] using source

/-- This is the precise unresolved deductive contract. The keyspace sums
are hypotheses; this theorem does not assert their truth. -/
theorem exact_keyspace_bounds_imply_recovery_129
    {Attack : Type*} [Fintype Attack] [MeasurableSpace Attack]
    [MeasurableSingletonClass Attack]
    (μ : Measure Attack) [IsProbabilityMeasure μ]
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (independent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μ)
    (measurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (uniform : ∀ run i key, μ.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (exactBounds : ∀ position : Fin 2, ∀ rival : Fin 255,
      (∑ key : RC4Core.Key, weights position rival
        (RC4Core.keyByte key (RC4ReferenceCalibration.outputPosition position))) ≤ -(2 : Int)^170) :
    μ.real {outcome | recoveryFailed runs cookie outcome} ≤ (1/2 : ℝ)^129 := by
  exact RC4ScoreMomentAttack.actual_uniform_key_attack_129 μ runs cookie independent
    measurable uniform (keyspace_sums_imply_actual_moments exactBounds)

end
end Cryptopals.RC4ScoreMomentReference
