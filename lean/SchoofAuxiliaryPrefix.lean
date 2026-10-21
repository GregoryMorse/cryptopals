import SchoofPrimeSearch
import SchoofGeneralSource

/-! Convert exact bounded prime search into typed odd auxiliary indices,
with coprimality, sufficient CRT width and a finite prime-count budget. -/
namespace Cryptopals.SchoofAuxiliaryPrefix

open Cryptopals.SchoofPrimeSearch
open Cryptopals.SchoofPrimeResidue
open Cryptopals.SchoofGeneralSource
open Cryptopals.SchoofPreparedHost
open Cryptopals.QuadraticTwistCount

private theorem half_index (q : Nat) (prime : Nat.Prime q) (large : 2 < q) :
    2 * ((q - 1) / 2) + 1 = q := by
  have odd := prime.eq_two_or_odd.resolve_left (by omega)
  omega

def toAuxiliary (p : Nat) [Fact (Nat.Prime p)] (q : Nat) : Option (Auxiliary p) :=
  if large : 2 < q then
    if tested : trialPrime q = true then
      if distinct : q ≠ p then
        let prime := (trial_prime_correct q).mp tested
        let index := half_index q prime large
        some {
          m := (q - 1) / 2
          positive := by omega
          prime := by rw [index]; exact prime
          primeToField := by
            rw [index]
            intro zero
            have divides := (CharP.cast_eq_zero_iff (ZMod p) p q).mp zero
            have same := (Nat.prime_dvd_prime_iff_eq (Fact.out : Nat.Prime p) prime).mp divides
            exact distinct same.symm
        }
      else none
    else none
  else none

theorem to_auxiliary_correct (p : Nat) [Fact (Nat.Prime p)] (q : Nat)
    (prime : Nat.Prime q) (large : 2 < q) (distinct : q ≠ p) :
    ∃ step, toAuxiliary p q = some step ∧ step.ell = q := by
  unfold toAuxiliary
  rw [dite_eq_left large, dite_eq_left ((trial_prime_correct q).mpr prime), dite_eq_left distinct]
  refine ⟨_, rfl, ?_⟩
  exact half_index q prime large

def convertPrefix (p : Nat) [Fact (Nat.Prime p)] : List Nat → Option (List (Auxiliary p))
  | [] => some []
  | q :: rest => do
      let step ← toAuxiliary p q
      let tail ← convertPrefix p rest
      some (step :: tail)

theorem convert_prefix_correct (p : Nat) [Fact (Nat.Prime p)] (values : List Nat)
    (previous modulus : Nat) (large : 2 ≤ previous)
    (valid : ValidPrefix p previous modulus values) :
    ∃ steps, convertPrefix p values = some steps ∧ CoprimePrefix steps modulus ∧
      steps.map Auxiliary.ell = values := by
  induction values generalizing previous modulus with
  | nil => exact ⟨[], rfl, trivial, rfl⟩
  | cons q rest ih =>
    obtain ⟨prime, larger, _, distinct, coprime, restValid⟩ := valid
    obtain ⟨step, converted, index⟩ := to_auxiliary_correct p q prime (by omega) distinct
    obtain ⟨tail, tailReturned, tailValid, tailIndices⟩ := ih q (modulus * q) (by omega) restValid
    refine ⟨step :: tail, ?_, ?_, ?_⟩
    · rw [convertPrefix, converted, tailReturned]
      rfl
    · change modulus.Coprime step.ell ∧ CoprimePrefix tail (modulus * step.ell)
      rw [index]
      exact ⟨coprime, tailValid⟩
    · simp only [List.map_cons, index, tailIndices]

def auxiliaryPrefix (p : Nat) [Fact (Nat.Prime p)] : Option (List (Auxiliary p)) := do
  let bound := 2 * p.sqrt + 2
  let (primes, _) ← selectPrefix p bound (Nat.size (2 * bound)) 2 1
  convertPrefix p primes

theorem prefix_correct (p : Nat) [Fact (Nat.Prime p)] :
    ∃ steps, auxiliaryPrefix p = some steps ∧ CoprimePrefix steps 1 ∧
      2 * (2 * p.sqrt + 2) < (steps.map Auxiliary.ell).prod ∧
      steps.length ≤ Nat.size (2 * (2 * p.sqrt + 2)) := by
  obtain ⟨values, final, selected, valid, product, wide, length⟩ :=
    default_prefix_exists p (2 * p.sqrt + 2)
  obtain ⟨steps, converted, coprime, indices⟩ := convert_prefix_correct p values 2 1 (by decide) valid
  refine ⟨steps, ?_, coprime, ?_, ?_⟩
  · rw [auxiliaryPrefix, selected]
    change convertPrefix p values = some steps
    exact converted
  · simpa only [indices, product] using wide
  · have sameLength := congrArg List.length indices
    simp only [List.length_map] at sameLength
    omega

end Cryptopals.SchoofAuxiliaryPrefix
