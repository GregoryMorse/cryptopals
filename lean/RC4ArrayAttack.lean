import RC4ArrayRefinement
import RC4ReferenceHistogramLoop
import RC4ReferenceHostRecovery
import RC4ReferencePowerLoop
import RC4ReferenceGenericRecovery

/-! Composition of the source-shaped RC4 table, histogram increment loop,
    and first-maximum integer selector for the fixed-reference attack. -/
namespace Cryptopals.RC4ArrayAttack

open Cryptopals.RC4AffinityJoint
open Cryptopals.RC4ReferenceRobustMoment
open Cryptopals.RC4ReferenceRobustMomentComplete

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def ciphertextCounts {n : Nat} (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Byte → Nat :=
  RC4ReferenceHistogramLoop.tally (fun index =>
    RC4ArrayRefinement.encryptByte
      (runs (RC4SampleHist.runIndex position) index)
      (RC4SampleHist.streamIndex position) (cookie position))

theorem ciphertext_counts_eq_model {n : Nat}
    (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) :
    ciphertextCounts runs cookie position =
      RC4ReferenceAlignment.ciphertextCounts runs cookie position := by
  unfold ciphertextCounts RC4ReferenceAlignment.ciphertextCounts
  simp only [RC4ArrayRefinement.encrypt_byte_eq_core,
    RC4ReferenceHistogramLoop.tally_eq_histogram]

/-- The same source-shaped ciphertext tally is used by the variable-table
    selector; only the reference weights change. -/
theorem ciphertext_counts_eq_generic {n : Nat}
    (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) :
    ciphertextCounts runs cookie position =
      RC4ReferenceGenericRecovery.ciphertextCounts
        (RC4ReferenceAlignment.sampleBytes runs) cookie position := by
  rw [ciphertext_counts_eq_model,
    RC4ReferenceAlignment.ciphertext_counts_eq_shifted]
  rfl

theorem variable_selected_eq_generic {n : Nat}
    (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte)
    (referenceCount : Fin 30 → Byte → Nat) (position : Fin 30) :
    RC4ReferenceHostSelector.winner
        (ciphertextCounts runs cookie position) (referenceCount position) =
      RC4ReferenceGenericRecovery.selected
        (RC4ReferenceAlignment.sampleBytes runs) cookie referenceCount position := by
  rw [RC4ReferenceGenericRecovery.selected, ← ciphertext_counts_eq_generic]

def selected {n : Nat} (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Byte :=
  RC4ReferenceHostSelector.winner (ciphertextCounts runs cookie position)
    (RC4ReferenceNearHostJoint.selectedCount
      RC4ReferenceHostRecovery.useZ16 position)

theorem selected_eq_model {n : Nat}
    (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) :
    selected runs cookie position =
      RC4ReferenceHostRecovery.selected runs cookie position := by
  simp only [selected, RC4ReferenceHostRecovery.selected,
    ciphertext_counts_eq_model]

theorem score_loop_eq_model {n : Nat}
    (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) (candidate : Byte) :
    RC4ReferencePowerLoop.scoreLoop
      (ciphertextCounts runs cookie position)
      (RC4ReferenceNearHostJoint.selectedCount
        RC4ReferenceHostRecovery.useZ16 position) candidate =
      RC4ReferenceIntegerModel.hostScore
        (RC4ReferenceAlignment.ciphertextCounts runs cookie position)
        (RC4ReferenceNearHostJoint.selectedCount
          RC4ReferenceHostRecovery.useZ16 position) candidate := by
  rw [RC4ReferencePowerLoop.score_loop_eq_host,
    ciphertext_counts_eq_model]

theorem uniform_wrong_or_no_certificate_mass_129
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (runs : Ω → Fin 16 → Fin 1016985400 → Key)
    (cookie : Fin 30 → Byte)
    (close16 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 0 value - q16 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (close32 : ∀ value : Byte,
      |RC4ReferenceCalibration.uniformKeyPopulation 1 value - q32 value| ≤
        (RC4ReferenceCounts.radiusCount : ℝ) /
          RC4ReferenceCounts.sampleCount)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome =>
        RC4ReferenceAlignment.sampleBytes (runs outcome) position = samples) =
        RC4Affinity.sampleWeight (selectedLaw
          RC4ReferenceHostRecovery.useZ16 position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected (runs outcome) cookie position ≠ cookie position ∨
        ¬RC4ReferenceHostDecision.certificate
          (ciphertextCounts (runs outcome) cookie position)
          (RC4ReferenceNearHostJoint.selectedCount
            RC4ReferenceHostRecovery.useZ16 position)
          1016985400 (selected (runs outcome) cookie position)) ≤
      (1 / 2 : ℝ) ^ 129 := by
  have bound := RC4ReferenceHostRecovery.uniform_wrong_or_no_certificate_mass_129
    mass nonnegative runs cookie close16 close32 marginal
  simpa only [selected_eq_model, ciphertext_counts_eq_model,
    RC4ReferenceAlignment.ciphertext_counts_eq_shifted,
    RC4ReferenceAlignment.keystreamCounts] using bound

end Cryptopals.RC4ArrayAttack
