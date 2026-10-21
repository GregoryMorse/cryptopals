import RC4L2Concrete
import RC4ScoreMomentTotal

/-! An exact squared-distance route from the pinned empirical RC4 table to
the actual uniform-key population. This reduces the unresolved actual-law
premise to one scalar inequality at each of z16 and z32. It does not assert
that either inequality holds for RC4. -/
namespace Cryptopals.RC4L2Transfer

open RC4ScoreMoment RC4ScoreMomentTotal RC4ScoreMomentTotalTail
open RC4ScoreMomentReference RC4ScoreMomentAttack
open RC4ReferenceRobustMoment RC4ReferenceCounts

noncomputable section

abbrev Byte := Fin 256

def squaredDistance (p q : Byte → ℝ) : ℝ :=
  ∑ value : Byte, (p value - q value)^2

theorem mean_transfer_square (p q f : Byte → ℝ) :
    (mean p f - mean q f)^2 ≤
      squaredDistance p q * (∑ value : Byte, (f value)^2) := by
  have identity : mean p f - mean q f =
      ∑ value : Byte, (p value - q value)*f value := by
    simp only [mean, ← Finset.sum_sub_distrib, sub_mul]
  rw [identity]
  exact Finset.sum_mul_sq_le_sq_mul_sq (Finset.univ : Finset Byte)
    (fun value => p value - q value) f

theorem reference_law_min (position : Fin 2) (value : Byte) :
    (1/300 : ℝ) ≤ referenceLaw position value := by
  fin_cases position
  · exact (by norm_num [sampleCount] : (1/300 : ℝ) ≤
      137266888856 / sampleCount).trans (q16_min value)
  · exact (by norm_num [sampleCount] : (1/300 : ℝ) ≤
      137301272674 / sampleCount).trans (q32_min value)

theorem sum_square_le_reference_second (position : Fin 2)
    (f : Byte → ℝ) :
    (∑ value : Byte, (f value)^2) ≤
      300 * mean (referenceLaw position) (fun value => (f value)^2) := by
  have pointwise (value : Byte) :
      (f value)^2 ≤ 300 * referenceLaw position value * (f value)^2 := by
    have h : 0 ≤ 300 * referenceLaw position value - 1 := by
      linarith [reference_law_min position value]
    nlinarith [mul_nonneg h (sq_nonneg (f value))]
  calc
    _ ≤ ∑ value : Byte,
        300 * referenceLaw position value * (f value)^2 :=
      Finset.sum_le_sum (fun value _ => pointwise value)
    _ = _ := by simp only [mean, Finset.mul_sum, mul_assoc]

theorem sum_fourth_le_reference_second (position : Fin 2)
    (f : Byte → ℝ) (bounded : ∀ value, |f value| ≤ 1/16) :
    (∑ value : Byte, ((f value)^2)^2) ≤
      (300/256 : ℝ) * mean (referenceLaw position)
        (fun value => (f value)^2) := by
  have pointwise (value : Byte) :
      ((f value)^2)^2 ≤ (1/256 : ℝ)*(f value)^2 := by
    have h := bounded value
    have square : (f value)^2 ≤ (1/256 : ℝ) := by
      have hs := (sq_le_sq₀ (abs_nonneg (f value))
        (by norm_num : (0 : ℝ) ≤ 1/16)).mpr h
      nlinarith [sq_abs (f value)]
    nlinarith [mul_nonneg (sq_nonneg (f value))
      (sub_nonneg.mpr square)]
  calc
    _ ≤ (1/256 : ℝ) * ∑ value : Byte, (f value)^2 := by
      rw [Finset.mul_sum]
      exact Finset.sum_le_sum (fun value _ => pointwise value)
    _ ≤ (300/256 : ℝ) * mean (referenceLaw position)
        (fun value => (f value)^2) := by
      have h := sum_square_le_reference_second position f
      nlinarith

theorem reference_first_slack (position : Fin 2) (rival : Fin 255) :
    mean (referenceLaw position) (normalizedWeights position rival) ≤
      -(1/2 : ℝ)^22 - 2*radius position - 1/(2 : ℝ)^25 := by
  fin_cases position
  · exact RC4L2Concrete.z16_reference_first_l2_transfer rival
  · exact RC4L2Concrete.z32_reference_first_l2_transfer rival

theorem reference_second_slack (position : Fin 2) (rival : Fin 255) :
    mean (referenceLaw position)
      (fun value => (normalizedWeights position rival value)^2) ≤
      varianceCap position - 2*radius position - 1/(2 : ℝ)^27 := by
  fin_cases position
  · exact RC4L2Concrete.z16_reference_second_l2_transfer rival
  · exact RC4L2Concrete.z32_reference_second_l2_transfer rival

theorem reference_second_uniform_cap (position : Fin 2) (rival : Fin 255) :
    mean (referenceLaw position)
      (fun value => (normalizedWeights position rival value)^2) ≤
      (7 : ℝ)/(2 : ℝ)^21 := by
  have h := reference_second_slack position rival
  fin_cases position <;> norm_num [varianceCap, radius] at * <;> linarith

def CloseLaw (p : Fin 2 → Byte → ℝ) : Prop :=
  ∀ position : Fin 2,
    squaredDistance (p position) (referenceLaw position) ≤ (1/2 : ℝ)^42

theorem close_law_implies_interior (p : Fin 2 → Byte → ℝ)
    (close : CloseLaw p) :
    Interior p normalizedWeights := by
  constructor
  · intro position rival
    let f := normalizedWeights position rival
    have second : (∑ value : Byte, (f value)^2) ≤
        300 * (7 : ℝ)/(2 : ℝ)^21 := by
      have h := sum_square_le_reference_second position f
      have cap := reference_second_uniform_cap position rival
      dsimp only [f] at h
      linarith
    have cauchy := mean_transfer_square (p position) (referenceLaw position) f
    have errorSquare : (mean (p position) f - mean (referenceLaw position) f)^2 ≤
        ((1/2 : ℝ)^25)^2 := by
      have dist := close position
      have nonnegative : 0 ≤ ∑ value : Byte, (f value)^2 :=
        Finset.sum_nonneg (fun _ _ => sq_nonneg _)
      have bound := mul_le_mul dist second nonnegative (by positivity)
      have numeric : (1/2 : ℝ)^42 * (300 * 7/(2 : ℝ)^21) ≤
          ((1/2 : ℝ)^25)^2 := by norm_num
      exact cauchy.trans (bound.trans numeric)
    have error : mean (p position) f - mean (referenceLaw position) f ≤
        (1/2 : ℝ)^25 := by nlinarith
    have reference := reference_first_slack position rival
    dsimp only [f] at error
    linarith
  · intro position rival
    let f := normalizedWeights position rival
    have second : (∑ value : Byte, ((f value)^2)^2) ≤
        (300/256 : ℝ) * ((7 : ℝ)/(2 : ℝ)^21) := by
      have h := sum_fourth_le_reference_second position f
        (normalized_weights_bounded position rival)
      have cap := reference_second_uniform_cap position rival
      dsimp only [f] at h
      nlinarith
    have cauchy := mean_transfer_square (p position) (referenceLaw position)
      (fun value => (f value)^2)
    have errorSquare :
        (mean (p position) (fun value => (f value)^2) -
          mean (referenceLaw position) (fun value => (f value)^2))^2 ≤
        ((1/2 : ℝ)^27)^2 := by
      have dist := close position
      have nonnegative : 0 ≤ ∑ value : Byte, ((f value)^2)^2 :=
        Finset.sum_nonneg (fun _ _ => sq_nonneg _)
      have bound := mul_le_mul dist second nonnegative (by positivity)
      have numeric : (1/2 : ℝ)^42 *
          ((300/256 : ℝ) * (7/(2 : ℝ)^21)) ≤
          ((1/2 : ℝ)^27)^2 := by norm_num
      exact cauchy.trans (bound.trans numeric)
    have error : mean (p position) (fun value => (f value)^2) -
        mean (referenceLaw position) (fun value => (f value)^2) ≤
        (1/2 : ℝ)^27 := by nlinarith
    have reference := reference_second_slack position rival
    dsimp only [f] at error
    linarith

theorem actual_close_law_implies_interior
    (close : CloseLaw RC4ReferenceCalibration.uniformKeyPopulation) :
    Interior RC4ReferenceCalibration.uniformKeyPopulation
      normalizedWeights :=
  close_law_implies_interior _ close

theorem reference_law_as_count (position : Fin 2) (value : Byte) :
    referenceLaw position value =
      (counts position value : ℝ)/(2 : ℝ)^45 := by
  fin_cases position
  · norm_num [referenceLaw, counts, q16, sampleCount]
  · norm_num [referenceLaw, counts, q32, sampleCount]

def keyspaceDelta (position : Fin 2) (value : Byte) : Int :=
  (RC4UniformBias.keyCount (RC4ReferenceCalibration.outputPosition position) value : Int) -
    (counts position value : Int)*(2 : Int)^83

theorem actual_minus_reference (position : Fin 2) (value : Byte) :
    RC4ReferenceCalibration.uniformKeyPopulation position value -
      referenceLaw position value =
        (keyspaceDelta position value : ℝ)/(2 : ℝ)^128 := by
  rw [RC4ReferenceCalibration.uniformKeyPopulation,
    RC4UniformBias.byteProbability, RC4UniformBias.keyspace_size,
    reference_law_as_count]
  unfold keyspaceDelta
  push_cast
  have positive : (2 : ℝ)^128 ≠ 0 := by positivity
  have scale : (2 : ℝ)^83 * (2 : ℝ)^45 = (2 : ℝ)^128 := by ring
  field_simp
  ring

def KeyspaceDistance : Prop :=
  ∀ position : Fin 2,
    (∑ value : Byte, (keyspaceDelta position value)^2) ≤ (2 : Int)^214

theorem keyspace_distance_implies_close_law
    (bounds : KeyspaceDistance) :
    CloseLaw RC4ReferenceCalibration.uniformKeyPopulation := by
  intro position
  have castBound :
      ((∑ value : Byte, (keyspaceDelta position value)^2 : Int) : ℝ) ≤
        (2 : ℝ)^214 := by exact_mod_cast bounds position
  have identity :
      squaredDistance (RC4ReferenceCalibration.uniformKeyPopulation position)
        (referenceLaw position) =
        ((∑ value : Byte, (keyspaceDelta position value)^2 : Int) : ℝ) /
          (2 : ℝ)^256 := by
    unfold squaredDistance
    simp_rw [actual_minus_reference]
    have pointwise (value : Byte) :
        ((keyspaceDelta position value : ℝ)/(2 : ℝ)^128)^2 =
          (((keyspaceDelta position value)^2 : Int) : ℝ)/(2 : ℝ)^256 := by
      push_cast
      ring
    simp_rw [pointwise]
    rw [← Finset.sum_div]
    norm_cast
  rw [identity]
  have positive : (0 : ℝ) < (2 : ℝ)^256 := by positivity
  apply (div_le_iff₀ positive).mpr
  nlinarith [castBound]

/-- Two exact squared-distance keyspace inequalities suffice for the full
modeled 30-byte recovery bound, including calibration rejection. The keyspace
inequalities are hypotheses and are not established by the empirical table. -/
theorem keyspace_distance_implies_total_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : MeasureTheory.Measure Reference) [MeasureTheory.IsProbabilityMeasure μR]
    (μA : MeasureTheory.Measure Attack) [MeasureTheory.IsProbabilityMeasure μA]
    (keys : Fin n → Reference → RC4Core.Key) (budget : minimumSamples ≤ n)
    (calibrationIndependent : ProbabilityTheory.iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run, ProbabilityTheory.iIndepFun
      (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key,
      μA.real {outcome | runs outcome run i = key} =
        1 / (Fintype.card RC4Core.Key : ℝ))
    (bounds : KeyspaceDistance) :
    RC4AffinityJoint.eventMass
      (fun pair : Reference × Attack => μR.real {pair.1}*μA.real {pair.2})
      (fun pair => ¬RC4ScoreMomentTotal.allIntegerGuards
        (fun position i => RC4Core.keyByte (keys i pair.1)
          (RC4ReferenceCalibration.outputPosition position)) ∨
        RC4ScoreMomentReference.recoveryFailed runs cookie pair.2) ≤
          (1/2 : ℝ)^128 := by
  exact conditional_total_wrong_or_rejected_128 μR μA keys budget
    calibrationIndependent calibrationMeasurable calibrationUniform
    runs cookie attackIndependent attackMeasurable attackUniform
    (actual_close_law_implies_interior
      (keyspace_distance_implies_close_law bounds))

end
end Cryptopals.RC4L2Transfer
