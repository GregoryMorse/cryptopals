import SchoofPrimeSearch
import Mathlib.Tactic

/-! Kernel-checked evaluation of the answer-free selector on the published
field. The prime list and product occur only as postconditions; neither
is supplied to the selector. This sharpens concrete bounds, not the generic
prime-density/bit-complexity theorem which remains a separate obligation.
-/
namespace Cryptopals.SchoofPublishedPrefix

abbrev field : Nat := 233970423115425145524320034830162017933

def selected : Option (List Nat × Nat) :=
  let bound := 2*field.sqrt+2
  SchoofPrimeSearch.selectPrefix field bound (Nat.size (2*bound)) 2 1

theorem computed_prefix : selected = some
    ([3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59], 961380175077106319535) := by
  decide +kernel

theorem computed_prefix_bounds (primes : List Nat) (modulus : Nat)
    (observed : selected = some (primes,modulus)) :
    primes.length = 16 ∧ (∀ q ∈ primes, q ≤ 59) ∧
      modulus = 961380175077106319535 := by
  rw [computed_prefix] at observed
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj observed)
  norm_num

end Cryptopals.SchoofPublishedPrefix
