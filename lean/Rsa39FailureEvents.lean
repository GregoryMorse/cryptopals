import Rsa39SourceLoops

/-!
Challenge 39's deterministic total-failure decomposition. Probability
bounds can be attached only after the source OS stream, bounded witness
samplers, and published prime-density premise have been coupled to these
finite events. This file makes wrong answers and no-answer outcomes explicit.
-/

namespace Cryptopals.Rsa39FailureEvents

open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeBands

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def KeySound (pair : Core × Core) : Prop :=
  pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores ∧
  pair.1 ≠ pair.2 ∧
  2^2047 ≤ candidate pair.1 * candidate pair.2 ∧
  candidate pair.1 * candidate pair.2 < 2^2048 ∧
  Nat.gcd ((candidate pair.1 - 1) * (candidate pair.2 - 1)) 3 = 1 ∧
  ∀ message < candidate pair.1 * candidate pair.2,
    Cryptopals.ModularArithmetic.powMod
      (Cryptopals.ModularArithmetic.powMod message 3
        (candidate pair.1 * candidate pair.2))
      (Cryptopals.RSA.inverse 3
        ((candidate pair.1 - 1) * (candidate pair.2 - 1))).toNat
      (candidate pair.1 * candidate pair.2) = message

def Misclassified (rounds : List KeyRound) : Prop :=
  ∃ round ∈ rounds,
    (∃ trial, some trial ∈ round.1 ∧ trial.2 ≠ primeGood trial.1) ∨
    (∃ trial, some trial ∈ round.2 ∧ trial.2 ≠ primeGood trial.1)

def PrimeFailure (rounds : List KeyRound) : Prop :=
  ∃ round ∈ rounds, observedPairTrial round.1 round.2 = none

def PairExhaustion (rounds : List KeyRound) : Prop :=
  ∀ round ∈ rounds, ∃ pair,
    observedPairTrial round.1 round.2 = some pair ∧ pairGood pair = false

def TotalFailure (rounds : List KeyRound) : Prop :=
  ¬ ∃ pair, sourceKeyFromObserved rounds = .found pair ∧ KeySound pair

theorem noMisclassified_iff (rounds : List KeyRound) :
    ¬ Misclassified rounds ↔
      ∀ round ∈ rounds,
        (∀ trial, some trial ∈ round.1 → trial.2 = primeGood trial.1) ∧
        (∀ trial, some trial ∈ round.2 → trial.2 = primeGood trial.1) := by
  constructor
  · intro hNo round hRound
    constructor
    · intro trial hTrial
      by_contra hWrong
      exact hNo ⟨round, hRound, Or.inl ⟨trial, hTrial, hWrong⟩⟩
    · intro trial hTrial
      by_contra hWrong
      exact hNo ⟨round, hRound, Or.inr ⟨trial, hTrial, hWrong⟩⟩
  · intro hNo hWrong
    obtain ⟨round, hRound, hTrial⟩ := hWrong
    have hAgreement := hNo round hRound
    rcases hTrial with ⟨trial, hMember, hDiff⟩ |
        ⟨trial, hMember, hDiff⟩
    · exact hDiff (hAgreement.1 trial hMember)
    · exact hDiff (hAgreement.2 trial hMember)

theorem found_key_sound (rounds : List KeyRound) (pair : Core × Core)
    (hNo : ¬ Misclassified rounds)
    (hFound : sourceKeyFromObserved rounds = .found pair) :
    KeySound pair := by
  have hAgreement := (noMisclassified_iff rounds).mp hNo
  have hBasic := sourceKeyFromObserved_found_sound rounds pair
    hAgreement hFound
  have hWidth := sourceKeyFromObserved_found_modulus_width rounds pair
    hAgreement hFound
  have hTotient := sourceKeyFromObserved_found_totient_coprime
    rounds pair hAgreement hFound
  exact ⟨hBasic.1, hBasic.2.1, hBasic.2.2.1,
    hWidth.1, hWidth.2, hTotient,
    fun message hInside => sourceKeyFromObserved_roundtrip
      rounds pair message hAgreement hFound hInside⟩

/-- The total wrong-or-no-key event is contained in three explicit finite
source events. The first counts Miller–Rabin disagreement, the second any
nested search abort/exhaustion, and the third all 256 pair rounds rejecting.
No outcome is silently dropped. -/
theorem total_failure_included (rounds : List KeyRound)
    (hFailure : TotalFailure rounds) :
    Misclassified rounds ∨ PrimeFailure rounds ∨ PairExhaustion rounds := by
  by_cases hWrong : Misclassified rounds
  · exact Or.inl hWrong
  · right
    cases hResult : sourceKeyFromObserved rounds with
    | abort =>
        left
        exact sourceKeyFromObserved_abort_implies_prime_failure rounds hResult
    | exhausted =>
        right
        exact (sourceKeyFromObserved_exhausted_iff rounds).mp hResult
    | found pair =>
        exact False.elim (hFailure ⟨pair, hResult,
          found_key_sound rounds pair hWrong hResult⟩)

end Cryptopals.Rsa39FailureEvents
