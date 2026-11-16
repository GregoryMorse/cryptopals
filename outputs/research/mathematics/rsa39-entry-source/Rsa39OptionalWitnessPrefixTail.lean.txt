import Rsa39OptionalWitness
import Rsa39WitnessPrefixTail

/-!
Compose eighty source prime-phase transitions when a witness slot may be
unreached. A rejected candidate contributes no phantom call. The controller
still has to identify its concrete passing-prefix and next-call events.
-/

namespace Cryptopals.Rsa39OptionalWitnessPrefixTail

open Cryptopals.Rsa39OptionalWitness
open Cryptopals.Rsa39WitnessPrefixTail
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39MillerRabinSource
open MeasureTheory ProbabilityTheory

theorem eighty_optional_source_witness_prefix_tail
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (passingPrefix : Nat → Set Ω)
    (selected : Nat → Ω → Option Choice)
    (position word trial passed : Nat → Choice → Nat)
    (hQuarter : ∀ k < 80, ∀ index,
      4 * (passingSamples (candidateWord (word k index))).card ≤
        candidateWord (word k index) - 3)
    (hPrefixCurrent : ∀ k < 80, ∀ index,
      ∃ pastEvent : Set (Finset.range (position k index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected k ω = some index} ∩ passingPrefix k) =
          pastBytes bytes (position k index) ⁻¹' pastEvent)
    (hNext : ∀ k < 80,
      passingPrefix (k + 1) =
        ⋃ index : Choice,
          ({ω | selected k ω = some index} ∩ passingPrefix k) ∩
            {ω | primePhaseStep witnessPass
              (.witness (trial k index) (word k index) (passed k index))
              (sampleLoop (candidateWord (word k index) - 3) 128
                (fun byte => bytes byte ω) 256 (position k index)).1 =
                (if passed k index + 1 = 80 then
                   .found (word k index)
                 else .witness (trial k index) (word k index)
                   (passed k index + 1))}) :
    P.real (passingPrefix 80) ≤
      (1 : ℝ) / 2^160 * P.real (passingPrefix 0) := by
  have hStep : ∀ k < 80,
      P.real (passingPrefix (k + 1)) ≤
        ((1 : ℝ) / 4) * P.real (passingPrefix k) := by
    intro k hk
    rw [hNext k hk]
    exact stopped_optional_source_witness_step_success_probability_on
      P bytes hIndependent hMeasurable hUniform
      (selected k) (position k) (word k) (trial k) (passed k)
      (passingPrefix k) (hQuarter k hk) (hPrefixCurrent k hk)
  have hTail := adaptive_prefix_tail_on
    P passingPrefix 80 ((1 : ℝ) / 4) (by norm_num) hStep
  have hPow : ((1 : ℝ) / 4)^80 = 1 / 2^160 := by
    norm_num [div_pow, show (4 : ℝ) = 2^2 by norm_num, ← pow_mul]
  rw [hPow] at hTail
  exact hTail

end Cryptopals.Rsa39OptionalWitnessPrefixTail
