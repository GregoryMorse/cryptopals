import Rsa39PrimeController
import Rsa39WitnessTable

/-!
Challenge 39: specialize the source-shaped candidate and prime controllers
to the hand-written Miller–Rabin witness test. The abstract controller
parameter is now tied to the exact modular arithmetic and base interval.
-/

namespace Cryptopals.Rsa39MillerRabinHost

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem candidateWord_odd (word : Nat) :
    candidateWord word % 2 = 1 := by
  unfold candidateWord
  omega

theorem candidateWord_at_least_five (word : Nat) :
    5 ≤ candidateWord word := by
  have hLower := (candidateWord_range word).1
  have hFive : 5 ≤ 2^1023 := by decide
  omega

theorem accepted_sample_iff_strongPass
    (word : Nat) (sample : Fin (candidateWord word - 3)) :
    witnessAccepted witnessPass (candidateWord word)
      (some sample.val) = true ↔
        strongPass (candidateWord word) (2 + sample.val) := by
  have hRange := sampled_basis_range
    (candidateWord word) sample.val sample.isLt
  simpa only [witnessAccepted] using
    witnessPass_iff_strongPass (candidateWord word)
      (2 + sample.val) (by omega) (candidateWord_odd word)
      (by omega) (by omega)

/-- The only way a witness step reports success is an accepted 80th
witness. All other branches continue, reject this candidate, or abort. -/
theorem witness_step_found_iff
    (trial word passed : Nat)
    (sample : Fin (candidateWord word - 3)) :
    primePhaseStep witnessPass (.witness trial word passed)
      (some sample.val) = .found word ↔
        passed + 1 = 80 ∧
          strongPass (candidateWord word) (2 + sample.val) := by
  have hAccepted := accepted_sample_iff_strongPass word sample
  by_cases hPass : witnessAccepted witnessPass (candidateWord word)
      (some sample.val) = true
  · have hStrong := hAccepted.mp hPass
    simp [primePhaseStep, hPass, hStrong]
  · have hFalse : witnessAccepted witnessPass (candidateWord word)
        (some sample.val) = false := Bool.eq_false_iff.mpr hPass
    simp [primePhaseStep, hFalse, hAccepted.not.mp hPass]

end Cryptopals.Rsa39MillerRabinHost
