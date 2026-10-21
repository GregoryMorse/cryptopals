import RC4MomentCalibrationHost
import RC4ScoreMomentTotal

/-! Complete host-shaped fresh calibration decision: the 255 shift loop,
the per-weight range check, both integer moment inequalities and the
minimum sample count. The population interior remains an explicit premise. -/

namespace Cryptopals.RC4MomentCalibrationDecision

open Cryptopals.RC4ScoreMomentTotal
open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def rowGuard {n : Nat} (keys : Fin n → Key) (position : Fin 2) : Prop :=
  ∀ rival : Fin 255,
    (∀ value : Byte,
      |RC4ScoreMomentReference.weights position rival value| ≤ (2 : Int)^60) ∧
    integerGuard (RC4ScoreMomentReference.weights position rival)
      (RC4MomentCalibrationHost.tally keys position) n position

def observedGuard {n : Nat} (keys : Fin n → Key) : Prop :=
  ∀ position : Fin 2, rowGuard keys position

def qualified {n : Nat} (keys : Fin n → Key) : Prop :=
  RC4ScoreMomentTotalTail.minimumSamples ≤ n ∧ observedGuard keys

theorem tally_eq_sample_histogram {n : Nat} (keys : Fin n → Key)
    (position : Fin 2) :
    RC4MomentCalibrationHost.tally keys position =
      RC4SampleHist.histogram (fun index => RC4Core.keyByte (keys index)
        (RC4ReferenceCalibration.outputPosition position)) := by
  funext value
  rw [RC4MomentCalibrationHost.tally_eq_model]
  rfl

theorem observed_guard_iff_model {n : Nat} (keys : Fin n → Key) :
    observedGuard keys ↔
      allIntegerGuards (fun position index => RC4Core.keyByte (keys index)
        (RC4ReferenceCalibration.outputPosition position)) := by
  simp only [observedGuard, rowGuard, allIntegerGuards,
    tally_eq_sample_histogram]
  constructor
  · intro accepted position rival
    exact (accepted position rival).2
  · intro accepted position rival
    exact ⟨RC4ScoreMomentReference.weights_bounded position rival,
      accepted position rival⟩

theorem qualified_iff_model {n : Nat} (keys : Fin n → Key)
    (budget : RC4ScoreMomentTotalTail.minimumSamples ≤ n) :
    qualified keys ↔
      allIntegerGuards (fun position index => RC4Core.keyByte (keys index)
        (RC4ReferenceCalibration.outputPosition position)) := by
  simp [qualified, budget, observed_guard_iff_model]

/-- The rejection theorem applies to the actual host-shaped decision.
Its exact uniform-key population interior is still an unproved premise. -/
theorem host_rejection_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω]
    [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin n → Ω → Key)
    (budget : RC4ScoreMomentTotalTail.minimumSamples ≤ n)
    (independent : iIndepFun keys μ)
    (measurable : ∀ i, Measurable (keys i))
    (uniform : ∀ i key, μ.real {outcome | keys i outcome = key} =
      1 / (Fintype.card Key : ℝ))
    (interior : Interior RC4ReferenceCalibration.uniformKeyPopulation
      RC4ScoreMomentReference.normalizedWeights) :
    μ.real {outcome | ¬qualified (fun i => keys i outcome)} ≤ (1/2 : ℝ)^130 := by
  simpa only [qualified_iff_model _ budget, all_integer_guards_iff] using
    (uniform_key_rejection_130 μ keys budget independent measurable uniform interior)

/-- The existing total event now uses the same host decision as the two
source runners. This theorem still requires the exact RC4-law interior. -/
theorem host_total_failure_128
    {Reference Attack : Type*} [Fintype Reference] [Fintype Attack]
    [MeasurableSpace Reference] [MeasurableSpace Attack]
    [MeasurableSingletonClass Reference]
    [MeasurableSingletonClass Attack]
    (μR : Measure Reference) [IsProbabilityMeasure μR]
    (μA : Measure Attack) [IsProbabilityMeasure μA]
    (keys : Fin n → Reference → Key)
    (budget : RC4ScoreMomentTotalTail.minimumSamples ≤ n)
    (calibrationIndependent : iIndepFun keys μR)
    (calibrationMeasurable : ∀ i, Measurable (keys i))
    (calibrationUniform : ∀ i key,
      μR.real {outcome | keys i outcome = key} =
        1 / (Fintype.card Key : ℝ))
    (runs : Attack → Fin 16 →
      Fin RC4ScoreMomentAttack.samples → Key)
    (cookie : Fin 30 → Byte)
    (attackIndependent : ∀ run,
      iIndepFun (fun i outcome => runs outcome run i) μA)
    (attackMeasurable : ∀ run i,
      Measurable (fun outcome => runs outcome run i))
    (attackUniform : ∀ run i key,
      μA.real {outcome | runs outcome run i = key} =
        1 / (Fintype.card Key : ℝ))
    (interior : Interior RC4ReferenceCalibration.uniformKeyPopulation
      RC4ScoreMomentReference.normalizedWeights) :
    RC4AffinityJoint.eventMass
      (fun pair : Reference × Attack => μR.real {pair.1} * μA.real {pair.2})
      (fun pair =>
        ¬qualified (fun i => keys i pair.1) ∨
          RC4ScoreMomentReference.recoveryFailed runs cookie pair.2) ≤
      (1/2 : ℝ)^128 := by
  simpa only [qualified_iff_model _ budget] using
    (conditional_total_wrong_or_rejected_128 μR μA keys budget
      calibrationIndependent calibrationMeasurable calibrationUniform
      runs cookie attackIndependent attackMeasurable attackUniform interior)

end Cryptopals.RC4MomentCalibrationDecision
