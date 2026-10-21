import RC4SampleHist
import RC4UniformBias

/-! The 17-run histogram attack instantiated with the exact uniform-key RC4
    byte law. Probability tails and bias separation remain named premises. -/
namespace Cryptopals.RC4UniformJoint

open Cryptopals.RC4SampleHist

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def streamPosition (index : Fin 2) : Nat :=
  if index.val = 0 then 15 else 31

noncomputable def distribution (index : Fin 2) : Byte → ℝ :=
  RC4UniformBias.byteProbability (streamPosition index)

theorem distribution_nonnegative (index : Fin 2) (value : Byte) :
    0 ≤ distribution index value :=
  RC4UniformBias.byte_probability_nonnegative _ _

theorem distribution_normalized (index : Fin 2) :
    (∑ value : Byte, distribution index value) = 1 :=
  RC4UniformBias.byte_probability_normalized _

def recoveredByte {n : Nat} (runs : Fin 17 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Byte :=
  RC4Correlation.winner (cookieCipherCounts runs cookie position)
    (calibrationCounts runs (alignment position))

theorem recovered_byte_eq_joint_winner {n : Nat}
    (runs : Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (position : Fin 30) :
    recoveredByte runs cookie position =
      RC4Correlation.winner
        (fun ciphertext => cookieCounts runs position
          (ciphertext ^^^ cookie position))
        (calibrationCounts runs (alignment position)) := by
  unfold recoveredByte
  congr 1
  funext ciphertext
  exact cookie_cipher_counts_shift runs cookie position ciphertext

def wrongCookie {n : Nat} (runs : Fin 17 → Fin n → Key)
    (cookie : Fin 30 → Byte) : Prop :=
  ∃ position, recoveredByte runs cookie position ≠ cookie position


theorem wrong_cookie_eq_joint_wrong {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (outcome : Ω) :
    wrongCookie (runs outcome) cookie ↔
      RC4CorrelationJoint.wrongOutput
        (fun outcome position => cookieCounts (runs outcome) position)
        (fun outcome index => calibrationCounts (runs outcome) index)
        alignment cookie outcome := by
  unfold wrongCookie RC4CorrelationJoint.wrongOutput
  simp only [recovered_byte_eq_joint_winner]

/-- Whole-cookie correctness for the exact modeled 17-run host estimator,
    conditional on a quantified actual-key gap and one-bin tail. -/
theorem uniform_key_cookie_wrong_mass_128
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (mass_nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (runs : Ω → Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (epsilon gap tail : ℝ) (n_positive : 0 < n)
    (population_gap : ∀ index delta, delta ≠ 0 →
      gap ≤ RC4Correlation.populationScore (distribution index) 0 -
        RC4Correlation.populationScore (distribution index) delta)
    (large_gap : 4 * epsilon < gap)
    (bin_tail : ∀ index : RC4CorrelationJoint.HistogramIndex × Byte,
      RC4CorrelationJoint.eventMass mass (fun outcome =>
        epsilon < |RC4CorrelationJoint.empirical
          (fun outcome position => cookieCounts (runs outcome) position)
          (fun outcome calibration => calibrationCounts (runs outcome) calibration)
          n outcome index.1 index.2 -
          RC4CorrelationJoint.population distribution alignment index.1 index.2|) ≤ tail)
    (budget : 8192 * tail ≤ (2 : ℝ) ^ (-128 : ℤ)) :
    RC4CorrelationJoint.eventMass mass
      (fun outcome => wrongCookie (runs outcome) cookie) ≤
        (2 : ℝ) ^ (-128 : ℤ) := by
  have h := RC4CorrelationJoint.whole_cookie_wrong_mass_128
    mass mass_nonnegative
    (fun outcome position => cookieCounts (runs outcome) position)
    (fun outcome calibration => calibrationCounts (runs outcome) calibration)
    distribution alignment cookie n epsilon gap tail n_positive
    (by intro outcome index; exact calibration_counts_sum (runs outcome) index)
    distribution_nonnegative distribution_normalized population_gap large_gap
    bin_tail budget
  simpa only [wrong_cookie_eq_joint_wrong] using h

end Cryptopals.RC4UniformJoint
