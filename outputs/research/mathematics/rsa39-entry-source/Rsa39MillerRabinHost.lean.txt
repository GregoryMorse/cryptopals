import Rsa39PrimeController
import Rsa39WitnessTable
import Rsa39PrimeWitnessCompleteness

/-!
Challenge 39: specialize the source-shaped candidate and prime controllers
to the hand-written Miller–Rabin witness test. The abstract controller
parameter is now tied to the exact modular arithmetic and base interval.
-/

namespace Cryptopals.Rsa39MillerRabinHost

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39PrimeWitnessCompleteness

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

theorem prime_sample_always_accepted
    (word : Nat) (sample : Fin (candidateWord word - 3))
    (hPrime : Nat.Prime (candidateWord word)) :
    witnessAccepted witnessPass (candidateWord word)
      (some sample.val) = true := by
  have hRange := sampled_basis_range
    (candidateWord word) sample.val sample.isLt
  simpa only [witnessAccepted] using
    witnessPass_of_prime (candidateWord word) (2 + sample.val)
      hPrime (candidateWord_odd word) (by omega) (by omega)

/-- An eligible genuine prime also passes the deterministic e=3 and
small-divisor screens preceding its eighty witness draws. -/
theorem eligible_prime_passes_screen
    (word : Nat) (hPrime : Nat.Prime (candidateWord word))
    (hThree : candidateWord word % 3 = 2) :
    candidateScreen (candidateWord word) = true := by
  have hMod : (candidateWord word - 1) % 3 = 1 := by omega
  have hGcd : Nat.gcd (candidateWord word - 1) 3 = 1 := by
    rw [Nat.gcd_comm, Nat.gcd_rec, hMod]
    decide
  have hNone : smallDivisors.any
      (fun divisor => candidateWord word % divisor == 0) = false := by
    apply Bool.eq_false_iff.mpr
    intro hSome
    obtain ⟨divisor, hDivisor, hZero⟩ := List.any_eq_true.mp hSome
    have hTwo : 2 ≤ divisor := by
      simp only [smallDivisors, List.mem_cons,
        List.not_mem_nil, or_false] at hDivisor
      omega
    have hLess := candidateWord_above_small_divisors
      word divisor hDivisor
    have hDvd : divisor ∣ candidateWord word :=
      Nat.dvd_of_mod_eq_zero (by simpa using hZero)
    exact (Nat.not_prime_of_dvd_of_lt hDvd hTwo hLess) hPrime
  simp [candidateScreen, hGcd, hNone]

theorem eligible_prime_starts_witnesses
    (trial word : Nat)
    (hPrime : Nat.Prime (candidateWord word))
    (hThree : candidateWord word % 3 = 2) :
    primePhaseStep witnessPass (.candidate trial) (some word) =
      .witness trial word 0 := by
  simp [primePhaseStep, eligible_prime_passes_screen word hPrime hThree]

/-- A genuine prime cannot be rejected by any successfully sampled source
witness. Its 80th passing witness ends this candidate search. -/
theorem prime_witness_step_of_prime
    (trial word passed : Nat)
    (sample : Fin (candidateWord word - 3))
    (hPrime : Nat.Prime (candidateWord word)) :
    primePhaseStep witnessPass (.witness trial word passed)
      (some sample.val) =
        if passed + 1 = 80 then .found word
        else .witness trial word (passed + 1) := by
  simp [primePhaseStep, prime_sample_always_accepted word sample hPrime]

/-- A prime survives every successfully sampled witness. Any list reaching
the configured 80th witness yields `.found`; every shorter prefix remains
in the witness phase with the exact number already passed. -/
theorem prime_witness_list_complete
    (trial word passed : Nat)
    (samples : List (Fin (candidateWord word - 3)))
    (hPrime : Nat.Prime (candidateWord word))
    (hPassed : passed < 80)
    (hBound : passed + samples.length ≤ 80) :
    samples.foldl
      (fun phase sample =>
        primePhaseStep witnessPass phase (some sample.val))
      (.witness trial word passed) =
        if passed + samples.length = 80 then .found word
        else .witness trial word (passed + samples.length) := by
  induction samples generalizing passed with
  | nil =>
      simp [hPassed.ne]
  | cons sample tail ih =>
      have hTailBound : passed + 1 + tail.length ≤ 80 := by
        simpa [List.length_cons, Nat.add_comm, Nat.add_left_comm,
          Nat.add_assoc] using hBound
      simp only [List.foldl_cons]
      rw [prime_witness_step_of_prime trial word passed sample hPrime]
      by_cases hFinish : passed + 1 = 80
      · have hEmpty : tail = [] := List.eq_nil_of_length_eq_zero (by omega)
        subst tail
        simp [hFinish, List.length_cons]
      · have hNext : passed + 1 < 80 := by omega
        rw [ite_eq_right hFinish]
        rw [ih (passed + 1) hNext hTailBound]
        simp [List.length_cons, Nat.add_comm, Nat.add_assoc]

theorem eligible_prime_eighty_witnesses_found
    (trial word : Nat)
    (samples : List (Fin (candidateWord word - 3)))
    (hPrime : Nat.Prime (candidateWord word))
    (hThree : candidateWord word % 3 = 2)
    (hLength : samples.length = 80) :
    samples.foldl
      (fun phase sample =>
        primePhaseStep witnessPass phase (some sample.val))
      (primePhaseStep witnessPass (.candidate trial) (some word)) =
        .found word := by
  rw [eligible_prime_starts_witnesses trial word hPrime hThree]
  have hRun := prime_witness_list_complete
    trial word 0 samples hPrime (by omega) (by omega)
  simpa [hLength] using hRun

end Cryptopals.Rsa39MillerRabinHost
