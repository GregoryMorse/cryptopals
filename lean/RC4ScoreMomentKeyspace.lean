import RC4ScoreMomentTotal

/-! Exact integer-keyspace formulation of the remaining RC4 population premise.
The keyspace inequalities are hypotheses, not claims proved about RC4. -/
namespace Cryptopals.RC4ScoreMomentKeyspace

open RC4ScoreMoment RC4ScoreMomentTotal RC4ScoreMomentTotalTail RC4ScoreMomentReference
open RC4ScoreMomentJoint RC4AffinityJoint RC4UniformBias RC4Core
open MeasureTheory ProbabilityTheory Classical

noncomputable section

set_option maxRecDepth 8192

abbrev Byte := Fin 256

theorem exact_key_weight_mean (position : Nat) (weights : Byte → Int) :
    mean (byteProbability position)
      (fun value => (weights value : ℝ)/(2 : ℝ)^64) =
        ((∑ key : RC4Core.Key, weights (keyByte key position) : Int) : ℝ)/(2 : ℝ)^192 := by
  have fibers := exact_key_weight_sum position weights
  have identity : mean (byteProbability position)
      (fun value => (weights value : ℝ)/(2 : ℝ)^64) =
      (∑ value : Byte, (keyCount position value : ℝ)*weights value)/(2 : ℝ)^192 := by
    simp only [mean, byteProbability, keyspace_size,
      Nat.cast_pow, Nat.cast_ofNat, div_mul_div_comm, ← Finset.sum_div]
    congr 1
    norm_num
  rw [identity, ← fibers]
  norm_cast

theorem exact_key_weight_second_mean (position : Nat) (weights : Byte → Int) :
    mean (byteProbability position)
      (fun value => ((weights value : ℝ)/(2 : ℝ)^64)^2) =
        ((∑ key : RC4Core.Key, (weights (keyByte key position))^2 : Int) : ℝ)/(2 : ℝ)^256 := by
  have first := exact_key_weight_mean position (fun value => (weights value)^2)
  calc
    _ = mean (byteProbability position)
          (fun value => (((weights value)^2 : Int) : ℝ)/(2 : ℝ)^64)/(2 : ℝ)^64 := by
        unfold mean
        rw [Finset.sum_div]
        apply Finset.sum_congr rfl
        intro value _
        push_cast
        ring
    _ = _ := by rw [first]; ring

def KeyspaceInterior : Prop :=
  ∀ position : Fin 2, ∀ rival : Fin 255,
    (∑ key : RC4Core.Key, weights position rival
      (keyByte key (RC4ReferenceCalibration.outputPosition position))) ≤
        (if position = 0 then -3*(2 : Int)^170 else -(2 : Int)^171) ∧
    (∑ key : RC4Core.Key, (weights position rival
      (keyByte key (RC4ReferenceCalibration.outputPosition position)))^2) ≤
        (if position = 0 then 7*(2 : Int)^235 else 7*(2 : Int)^234)

theorem keyspace_bounds_imply_interior (bounds : KeyspaceInterior) :
    Interior RC4ReferenceCalibration.uniformKeyPopulation normalizedWeights := by
  constructor
  · intro position rival
    have integerBound := (bounds position rival).1
    have castBound :
        ((∑ key : RC4Core.Key, weights position rival
          (keyByte key (RC4ReferenceCalibration.outputPosition position)) : Int) : ℝ) ≤
        ((if position = 0 then -3*(2 : Int)^170 else -(2 : Int)^171) : ℝ) := by
      exact_mod_cast integerBound
    have realBound := exact_key_weight_mean
      (RC4ReferenceCalibration.outputPosition position) (weights position rival)
    change mean (byteProbability (RC4ReferenceCalibration.outputPosition position))
      (fun value => (weights position rival value : ℝ)/(2 : ℝ)^64) ≤
        -(1/2 : ℝ)^22 - 2*radius position
    rw [realBound]
    apply (div_le_div_of_nonneg_right castBound
      (by positivity : (0 : ℝ) ≤ (2 : ℝ)^192)).trans
    fin_cases position <;> norm_num [radius]
  · intro position rival
    have integerBound := (bounds position rival).2
    have castBound :
        ((∑ key : RC4Core.Key, (weights position rival
          (keyByte key (RC4ReferenceCalibration.outputPosition position)))^2 : Int) : ℝ) ≤
        ((if position = 0 then 7*(2 : Int)^235 else 7*(2 : Int)^234) : ℝ) := by
      exact_mod_cast integerBound
    have realBound := exact_key_weight_second_mean
      (RC4ReferenceCalibration.outputPosition position) (weights position rival)
    change mean (byteProbability (RC4ReferenceCalibration.outputPosition position))
      (fun value => ((weights position rival value : ℝ)/(2 : ℝ)^64)^2) ≤
        varianceCap position - 2*radius position
    rw [realBound]
    apply (div_le_div_of_nonneg_right castBound
      (by positivity : (0 : ℝ) ≤ (2 : ℝ)^256)).trans
    fin_cases position <;> norm_num [radius, varianceCap]

/-- The exact integer keyspace contract implies total failure, including
calibration rejection. The contract itself is not proved for RC4. -/
theorem keyspace_bounds_imply_total_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference] [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (keys : Fin n → Reference → RC4Core.Key) (budget : minimumSamples ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key, μR.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (runs : Attack → Fin 16 → Fin RC4ScoreMomentAttack.samples → RC4Core.Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run, iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i, Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key, μA.real {outcome | runs outcome run i = key} =
      1 / (Fintype.card RC4Core.Key : ℝ))
    (bounds : KeyspaceInterior) :
    eventMass (fun pair : Reference × Attack => μR.real {pair.1}*μA.real {pair.2})
      (fun pair => ¬RC4ScoreMomentTotal.allIntegerGuards (fun position i => RC4Core.keyByte (keys i pair.1)
        (RC4ReferenceCalibration.outputPosition position)) ∨
          RC4ScoreMomentReference.recoveryFailed runs cookie pair.2) ≤ (1/2 : ℝ)^128 := by
  exact conditional_total_wrong_or_rejected_128 μR μA keys budget
    calibrationIndependent calibrationMeasurable calibrationUniform
    runs cookie attackIndependent attackMeasurable attackUniform
    (keyspace_bounds_imply_interior bounds)

end
end Cryptopals.RC4ScoreMomentKeyspace
