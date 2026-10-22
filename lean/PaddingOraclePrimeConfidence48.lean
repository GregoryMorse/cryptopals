import PaddingOracleRsa48
import Rsa39StrongQuarter
import Rsa39WitnessTable

/-!
The probabilistic reference route for the historical OpenSSL Challenge 48 P.
The manual Python/C# Miller–Rabin checks draw eighty fresh bases per factor
from the exact interval `2..n-2`.  An accepted composite is rare under the
stated uniform table laws; the shared Q is separately certified.

This theorem controls false acceptance, not the probability that an arbitrary
composite fixture is rejected.  The latter would be a no-answer event and
cannot be bounded without a premise about fixture generation or a deterministic
primality certificate for `referenceP`. The active fixture uses a different,
fully Lucas-certified P and has an unconditional completion theorem.
-/

namespace Cryptopals.PaddingOraclePrimeConfidence48

def referenceP : Nat := 34560074197842264993722563738711034496395820962512120888793686154464243765386287610495146152610096133528720893571317

open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.CompletePaddingOracle
open Cryptopals.PaddingOracleTrace48
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.RSABroadcast
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39StrongQuarter
open MeasureTheory ProbabilityTheory

def Accepted {Ω : Type*} (factor : Nat)
    (draws : Ω → Fin 80 → Fin (factor - 3)) (ω : Ω) : Prop :=
  ∀ slot, witnessPass factor (2 + (draws ω slot).val) = true

def FalseAcceptance {Ω : Type*}
    (pDraws : Ω → Fin 80 → Fin (referenceP - 3))
    (qDraws : Ω → Fin 80 → Fin (concreteQ - 3)) (ω : Ω) : Prop :=
  (¬referenceP.Prime ∧ Accepted referenceP pDraws ω) ∨
  (¬concreteQ.Prime ∧ Accepted concreteQ qDraws ω)

theorem accepted_without_false_acceptance {Ω : Type*}
    (pDraws : Ω → Fin 80 → Fin (referenceP - 3))
    (qDraws : Ω → Fin 80 → Fin (concreteQ - 3)) (ω : Ω)
    (hP : Accepted referenceP pDraws ω)
    (hQ : Accepted concreteQ qDraws ω)
    (hSound : ¬FalseAcceptance pDraws qDraws ω) :
    referenceP.Prime ∧ concreteQ.Prime := by
  constructor
  · by_contra hComposite
    exact hSound (Or.inl ⟨hComposite, hP⟩)
  · by_contra hComposite
    exact hSound (Or.inr ⟨hComposite, hQ⟩)

theorem false_acceptance_probability
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (pDraws : Ω → Fin 80 → Fin (referenceP - 3))
    (qDraws : Ω → Fin 80 → Fin (concreteQ - 3))
    (hPLaw : HasLaw pDraws
      (uniformOn (Set.univ : Set (Fin 80 → Fin (referenceP - 3)))) P) :
    P.real {ω | FalseAcceptance pDraws qDraws ω} ≤ (1 : ℝ) / 2^160 := by
  classical
  let badP : Set Ω := {ω | ¬referenceP.Prime ∧ Accepted referenceP pDraws ω}
  let badQ : Set Ω := {ω | ¬concreteQ.Prime ∧ Accepted concreteQ qDraws ω}
  have hP : P.real badP ≤ (1 : ℝ) / 4^80 := by
    by_cases hPrime : referenceP.Prime
    · simp [badP, hPrime]
    · have hQuarter : 4 * (passingSamples referenceP).card ≤ referenceP - 3 :=
        source_quarter_of_full_quarter referenceP (by decide +kernel)
          (full_source_quarter referenceP (by decide +kernel)
            (by decide +kernel) hPrime)
      calc
        P.real badP ≤ P.real {ω | Accepted referenceP pDraws ω} :=
          measureReal_mono (by intro ω h; exact h.2)
        _ ≤ (1 : ℝ) / 4^80 :=
          source_eighty_witness_bound P referenceP (by decide +kernel)
            hQuarter pDraws hPLaw
  have hQ : P.real badQ = 0 := by
    simp [badQ, Cryptopals.PaddingOracleRsa48.concrete_q_prime]
  calc
    P.real {ω | FalseAcceptance pDraws qDraws ω} = P.real (badP ∪ badQ) := by
      congr 1
    _ ≤ P.real badP + P.real badQ := measureReal_union_le _ _
    _ = P.real badP := by rw [hQ]; ring
    _ ≤ (1 : ℝ) / 4^80 := hP
    _ = (1 : ℝ) / 2^160 := by norm_num

/-- The acceptance error and at most 160 bounded witness-sampler aborts
    together fit the engineering budget.  `hSampler` must be supplied by a
    source-level IID-byte argument; it is not inferred from the host fixture. -/
theorem validation_fault_budget
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (pDraws : Ω → Fin 80 → Fin (referenceP - 3))
    (qDraws : Ω → Fin 80 → Fin (concreteQ - 3))
    (hPLaw : HasLaw pDraws
      (uniformOn (Set.univ : Set (Fin 80 → Fin (referenceP - 3)))) P)
    (samplerAbort : Set Ω)
    (hSampler : P.real samplerAbort ≤ (160 : ℝ) / 2^256) :
    P.real ({ω | FalseAcceptance pDraws qDraws ω} ∪ samplerAbort) <
      (1 : ℝ) / 2^128 := by
  have hFalse := false_acceptance_probability P pDraws qDraws hPLaw
  have hUnion := measureReal_union_le (μ := P)
    {ω | FalseAcceptance pDraws qDraws ω} samplerAbort
  calc
    P.real ({ω | FalseAcceptance pDraws qDraws ω} ∪ samplerAbort) ≤
        P.real {ω | FalseAcceptance pDraws qDraws ω} + P.real samplerAbort := hUnion
    _ ≤ (1 : ℝ) / 2^160 + 160 / 2^256 := add_le_add hFalse hSampler
    _ < (1 : ℝ) / 2^128 := by norm_num

end Cryptopals.PaddingOraclePrimeConfidence48
