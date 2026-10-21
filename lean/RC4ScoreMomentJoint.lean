import RC4ScoreMoment
import RC4ReferenceEventPushforward
import RC4ReferenceSampler

/-! Distribution-free false qualification for all 510 RC4 score moments.
Both positions may use the same independent fresh-key sequence. The event
requires qualification to accept; rejection is a separate failure event.
-/
namespace Cryptopals.RC4ScoreMomentJoint

set_option maxRecDepth 8192

open RC4AffinityJoint RC4ScoreMoment
open MeasureTheory ProbabilityTheory
open Classical

noncomputable section

abbrev Byte := Fin 256

def allGuards (f : Fin 2 → Fin 255 → Byte → ℝ) (n : Nat)
    (sample : Fin 2 → Fin n → Byte) : Prop :=
  ∀ position rival, guardAccepted (f position rival) n ((1/2)^22)
    (meanRadius position) (varianceCap position) (varianceRadius position) (sample position)

theorem sample_event_pushforward {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (sample : Ω → Fin n → Byte) (p : Byte → ℝ)
    (event : (Fin n → Byte) → Prop)
    (marginal : ∀ samples, eventMass mass (fun outcome => sample outcome = samples) =
      RC4Affinity.sampleWeight p samples) :
    eventMass mass (fun outcome => event (sample outcome)) =
      ∑ samples : Fin n → Byte, if event samples then RC4Affinity.sampleWeight p samples else 0 := by
  exact RC4ReferenceEventPushforward.single_event_mass_eq_sample_sum mass
    (fun outcome _ => sample outcome) (fun _ => p) 0 event marginal

theorem all_mean_false_qualification_130 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 2 → Fin n → Byte) (p : Fin 2 → Byte → ℝ)
    (f : Fin 2 → Fin 255 → Byte → ℝ) (budget : 100*2^27 ≤ n)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (normalized : ∀ position, (∑ value : Byte, p position value) = 1)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => allGuards f n (sample outcome) ∧
      ∃ position rival, -(1/2 : ℝ)^22 < mean (p position) (f position rival)) ≤
        (1/2 : ℝ)^130 := by
  classical
  let events : (Fin 2 × Fin 255) → Ω → Prop := fun pair outcome =>
    guardAccepted (f pair.1 pair.2) n ((1/2)^22) (meanRadius pair.1)
      (varianceCap pair.1) (varianceRadius pair.1) (sample outcome pair.1) ∧
        -(1/2 : ℝ)^22 < mean (p pair.1) (f pair.1 pair.2)
  have one (pair : Fin 2 × Fin 255) : eventMass mass (events pair) ≤ 2*Real.exp (-100) := by
    by_cases bad : -(1/2 : ℝ)^22 < mean (p pair.1) (f pair.1 pair.2)
    · have lifted := sample_event_pushforward mass (fun outcome => sample outcome pair.1)
        (p pair.1) (guardAccepted (f pair.1 pair.2) n ((1/2)^22)
          (meanRadius pair.1) (varianceCap pair.1) (varianceRadius pair.1)) (marginal pair.1)
      simpa only [events, bad, and_true, lifted, acceptedMass] using
        row_false_guard_100 (p pair.1) (f pair.1 pair.2) n pair.1 budget
          (pNonnegative pair.1) (normalized pair.1) (bounded pair.1 pair.2) bad
    · simp only [events, eventMass, bad, and_false, ite_false, Finset.sum_const_zero]
      positivity
  have included : eventMass mass (fun outcome => allGuards f n (sample outcome) ∧
      ∃ position rival, -(1/2 : ℝ)^22 < mean (p position) (f position rival)) ≤
        eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
    apply event_mass_mono mass nonnegative
    rintro outcome ⟨guards, position, rival, bad⟩
    exact ⟨(position,rival), guards position rival, bad⟩
  apply (included.trans (event_mass_le_union mass nonnegative events)).trans
  calc
    _ ≤ ∑ _pair : Fin 2 × Fin 255, 2*Real.exp (-100) :=
      Finset.sum_le_sum (fun pair _ => one pair)
    _ = 1020*Real.exp (-100) := by simp; ring
    _ ≤ _ := calibration_union_budget_130

theorem all_score_moment_false_qualification_130 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 2 → Fin n → Byte) (p q : Fin 2 → Byte → ℝ)
    (f : Fin 2 → Fin 255 → Byte → ℝ) (budget : 100*2^27 ≤ n)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (normalized : ∀ position, (∑ value : Byte, p position value) = 1)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (dominates : ∀ position rival value,
      Real.sqrt (q position (value ^^^ Fin.succ rival) / q position value) ≤
        1 + f position rival value)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => allGuards f n (sample outcome) ∧
      ∃ position rival, 1-(1/2 : ℝ)^22 <
        RC4FixedReference.scoreMoment (p position) (q position) (Fin.succ rival)) ≤
      (1/2 : ℝ)^130 := by
  apply (event_mass_mono mass nonnegative _ _ ?_).trans
    (all_mean_false_qualification_130 mass nonnegative sample p f budget
      pNonnegative normalized bounded marginal)
  rintro outcome ⟨guards, position, rival, bad⟩
  refine ⟨guards, position, rival, ?_⟩
  have upper := upper_weights_bound_score_moment (p position) (q position)
    (f position rival) (Fin.succ rival) (pNonnegative position)
    (normalized position) (dominates position rival)
  linarith

theorem uniform_key_score_moment_false_qualification_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω] [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin n → Ω → RC4Core.Key) (budget : 100*2^27 ≤ n)
    (independent : iIndepFun keys μ) (measurable : ∀ i, Measurable (keys i))
    (uniform : ∀ i key, μ.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (q : Fin 2 → Byte → ℝ) (f : Fin 2 → Fin 255 → Byte → ℝ)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (dominates : ∀ position rival value,
      Real.sqrt (q position (value ^^^ Fin.succ rival) / q position value) ≤
        1 + f position rival value) :
    let sample := fun outcome position i => RC4Core.keyByte (keys i outcome)
      (RC4ReferenceCalibration.outputPosition position)
    μ.real {outcome | allGuards f n (sample outcome) ∧
      ∃ position rival, 1-(1/2 : ℝ)^22 < RC4FixedReference.scoreMoment
        (RC4ReferenceCalibration.uniformKeyPopulation position) (q position) (Fin.succ rival)} ≤
      (1/2 : ℝ)^130 := by
  dsimp only
  rw [← RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply all_score_moment_false_qualification_130 _ (fun _ => measureReal_nonneg) _
    RC4ReferenceCalibration.uniformKeyPopulation q f budget
    (fun position => RC4UniformBias.byte_probability_nonnegative _)
    (fun position => RC4UniformBias.byte_probability_normalized _) bounded dominates
  intro position samples
  rw [RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply RC4ReferenceSampler.product_byte_sequence_law μ _
    (independent.comp (fun _ key => RC4Core.keyByte key (RC4ReferenceCalibration.outputPosition position))
      (fun _ => measurable_of_finite _))
  intro i value
  exact RC4UniformKeyMeasure.key_byte_law_of_uniform_key μ (keys i) (measurable i)
    (uniform i) (RC4ReferenceCalibration.outputPosition position) value

theorem exact_key_weight_sum (position : Nat) (weights : Byte → Int) :
    (∑ value : Byte, (RC4UniformBias.keyCount position value : Int)*weights value) =
      ∑ key : RC4Core.Key, weights (RC4Core.keyByte key position) := by
  have fibers := Finset.sum_fiberwise_of_maps_to'
    (s := (Finset.univ : Finset RC4Core.Key)) (t := (Finset.univ : Finset Byte))
    (g := fun key => RC4Core.keyByte key position) (by intro key _; simp) weights
  simpa only [Finset.sum_const, nsmul_eq_mul, RC4UniformBias.keyCount] using fibers

theorem integer_key_sum_implies_moment_gap (position : Nat) (weights : Byte → Int)
    (exactBound : (∑ key : RC4Core.Key, weights (RC4Core.keyByte key position)) ≤ -(2 : Int)^170) :
    mean (RC4UniformBias.byteProbability position)
      (fun value => (weights value : ℝ)/(2 : ℝ)^64) ≤ -(1/2 : ℝ)^22 := by
  have fibers := exact_key_weight_sum position weights
  have realBound : (∑ value : Byte, (RC4UniformBias.keyCount position value : ℝ)*weights value) ≤
      -(2 : ℝ)^170 := by
    have integerBound := fibers.trans_le exactBound
    exact_mod_cast integerBound
  have identity : mean (RC4UniformBias.byteProbability position)
      (fun value => (weights value : ℝ)/(2 : ℝ)^64) =
      (∑ value : Byte, (RC4UniformBias.keyCount position value : ℝ)*weights value)/(2 : ℝ)^192 := by
    simp only [mean, RC4UniformBias.byteProbability, RC4UniformBias.keyspace_size,
      Nat.cast_pow, Nat.cast_ofNat, div_mul_div_comm, ← Finset.sum_div]
    congr 1
    norm_num
  rw [identity]
  exact (div_le_div_of_nonneg_right realBound (by positivity : (0 : ℝ) ≤ (2 : ℝ)^192)).trans
    (by norm_num)

def integerGuard (weights : Byte → Int) (counts : Byte → Nat) (n : Nat) (position : Fin 2) : Prop :=
  (∑ value : Byte, (counts value : Int)*weights value) ≤
    (if position = 0 then -3*(2 : Int)^42*n else -(2 : Int)^43*n) ∧
  (∑ value : Byte, (counts value : Int)*(weights value)^2) ≤
    7*(2 : Int)^(if position = 0 then 107 else 106)*n

theorem integer_weight_range (weight : Int) (bounded : |weight| ≤ (2 : Int)^60) :
    |(weight : ℝ)/(2 : ℝ)^64| ≤ 1/16 := by
  have realBound : |(weight : ℝ)| ≤ (2 : ℝ)^60 := by exact_mod_cast bounded
  rw [abs_div, abs_of_pos (by positivity : (0 : ℝ) < (2 : ℝ)^64)]
  exact (div_le_div_of_nonneg_right realBound (by positivity : (0 : ℝ) ≤ (2 : ℝ)^64)).trans
    (by norm_num)

theorem histogram_integer_linear_sum (sample : Fin n → Byte) (weights : Byte → Int) :
    (∑ i : Fin n, (weights (sample i) : ℝ)/(2 : ℝ)^64) =
      ((∑ value : Byte, (RC4SampleHist.histogram sample value : Int)*weights value) : Int)/(2 : ℝ)^64 := by
  rw [← Finset.sum_div]
  congr 1
  have identity := RC4ReferenceSampleScore.histogram_weight_sum sample (fun value => (weights value : ℝ))
  simpa only [Int.cast_sum, Int.cast_mul, Int.cast_natCast] using identity.symm

theorem histogram_integer_square_sum (sample : Fin n → Byte) (weights : Byte → Int) :
    (∑ i : Fin n, ((weights (sample i) : ℝ)/(2 : ℝ)^64)^2) =
      ((∑ value : Byte, (RC4SampleHist.histogram sample value : Int)*(weights value)^2) : Int)/(2 : ℝ)^128 := by
  simp only [div_pow]
  rw [← Finset.sum_div]
  have denominator : ((2 : ℝ)^64)^2 = (2 : ℝ)^128 := by ring
  rw [denominator]
  congr 1
  have identity := RC4ReferenceSampleScore.histogram_weight_sum sample (fun value => (weights value : ℝ)^2)
  simpa only [Int.cast_sum, Int.cast_mul, Int.cast_natCast, Int.cast_pow] using identity.symm

theorem integer_histogram_guard_iff (sample : Fin n → Byte) (weights : Byte → Int) (position : Fin 2) :
    integerGuard weights (RC4SampleHist.histogram sample) n position ↔
      guardAccepted (fun value => (weights value : ℝ)/(2 : ℝ)^64) n ((1/2)^22)
        (meanRadius position) (varianceCap position) (varianceRadius position) sample := by
  rw [guardAccepted, histogram_integer_linear_sum, histogram_integer_square_sum]
  simp only [integerGuard]
  have positive64 : (0 : ℝ) < (2 : ℝ)^64 := by positivity
  have positive128 : (0 : ℝ) < (2 : ℝ)^128 := by positivity
  rw [div_le_iff₀ positive64, div_le_iff₀ positive128]
  fin_cases position <;> norm_num [meanRadius, varianceCap, varianceRadius] <;> ring_nf <;> norm_cast

end
end Cryptopals.RC4ScoreMomentJoint
