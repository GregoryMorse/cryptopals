import RC4ReferenceSampler
import Mathlib.Probability.UniformOn

/-! An explicit ideal experiment: every one of the sixteen alignment
    runs draws a fresh, uniformly random 128-bit key for each sample. -/
namespace Cryptopals.RC4ReferenceCanonicalExperiment

open MeasureTheory ProbabilityTheory

abbrev Key := RC4Core.Key
abbrev Experiment (n : Nat) := Fin 16 × Fin n → Key

noncomputable def uniformKeyMeasure : Measure Key :=
  uniformOn Set.univ

instance : IsProbabilityMeasure uniformKeyMeasure := by
  unfold uniformKeyMeasure
  infer_instance

noncomputable def experimentMeasure (n : Nat) : Measure (Experiment n) :=
  Measure.pi (fun _ : Fin 16 × Fin n => uniformKeyMeasure)

instance (n : Nat) : IsProbabilityMeasure (experimentMeasure n) := by
  unfold experimentMeasure uniformKeyMeasure
  infer_instance

def runs {n : Nat} (outcome : Experiment n)
    (run : Fin 16) (index : Fin n) : Key :=
  outcome (run, index)

theorem run_keys_independent {n : Nat} (run : Fin 16) :
    iIndepFun (fun i (outcome : Experiment n) => runs outcome run i)
      (experimentMeasure n) := by
  have all : iIndepFun
      (fun pair (outcome : Experiment n) => outcome pair)
      (experimentMeasure n) := by
    unfold experimentMeasure
    exact iIndepFun_pi (X := fun _ => id)
      (fun _ => aemeasurable_id)
  have selected := all.precomp (g := fun i : Fin n => (run, i)) (by
    intro i j equal
    exact congrArg Prod.snd equal)
  simpa only [runs] using selected

theorem run_key_measurable {n : Nat} (run : Fin 16) (index : Fin n) :
    Measurable (fun outcome : Experiment n => runs outcome run index) := by
  exact measurable_pi_apply (run, index)

theorem run_key_uniform {n : Nat} (run : Fin 16) (index : Fin n)
    (key : Key) :
    (experimentMeasure n).real
      {outcome | runs outcome run index = key} =
        1 / (Fintype.card Key : ℝ) := by
  have measured : experimentMeasure n
      {outcome | runs outcome run index = key} =
        uniformKeyMeasure {key} := by
    have eval := (measurePreserving_eval
      (fun _ : Fin 16 × Fin n => uniformKeyMeasure) (run, index)).map_eq
    calc
      experimentMeasure n {outcome | runs outcome run index = key} =
          (experimentMeasure n).map
            (fun outcome => runs outcome run index) {key} := by
              rw [Measure.map_apply (run_key_measurable run index)
                (measurableSet_singleton key)]
              rfl
      _ = uniformKeyMeasure {key} := by
        exact congrArg (fun measure : Measure Key => measure {key}) eval
  change (experimentMeasure n
    {outcome | runs outcome run index = key}).toReal = _
  rw [measured]
  simp [uniformKeyMeasure, uniformOn_univ]

theorem canonical_attack_wrong_or_no_certificate_129
    (cookie : Fin 30 → Fin 256)
    (close16 : ∀ value : Fin 256,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value -
        RC4ReferenceRobustMoment.q16 value| ≤
          (RC4ReferenceCounts.radiusCount : ℝ) /
            RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Fin 256,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value -
        RC4ReferenceRobustMoment.q32 value| ≤
          (RC4ReferenceCounts.radiusCount : ℝ) /
            RC4ReferenceCounts.sampleCount) :
    (experimentMeasure 1016985400).real {outcome |
      ∃ position : Fin 30,
        RC4ArrayAttack.selected (runs outcome) cookie position ≠
          cookie position ∨
        ¬RC4ReferenceHostDecision.certificate
          (RC4ArrayAttack.ciphertextCounts
            (runs outcome) cookie position)
          (RC4ReferenceNearHostJoint.selectedCount
            RC4ReferenceHostRecovery.useZ16 position)
          1016985400
          (RC4ArrayAttack.selected (runs outcome) cookie position)} ≤
      (1 / 2 : ℝ) ^ 129 := by
  exact RC4ReferenceSampler.uniform_array_attack_wrong_or_no_certificate_129
    (experimentMeasure 1016985400) runs cookie close16 close32
    run_keys_independent run_key_measurable run_key_uniform

end Cryptopals.RC4ReferenceCanonicalExperiment
