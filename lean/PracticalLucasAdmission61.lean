import PrattTree
import DuplicateRSA61TrialPrime
import PrattField

set_option autoImplicit false

/-! A finite, executable Lucas certificate for an arbitrary supplied
candidate and complete factor table. This is the mathematical admission
route used before a factor-table-backed prime is accepted. -/
namespace Cryptopals.PracticalLucasAdmission61

open Cryptopals.DuplicateRSA61TrialPrime
open Cryptopals.PrattField
open Cryptopals.PrattTree
open Cryptopals.ModularArithmetic

def Conditions (n witness : Nat) (factors : List Nat) : Prop :=
  2 <= n ∧ n - 1 = factors.prod ∧
  (forall factor, factor ∈ factors -> trialPrime factor = true) ∧
  powMod witness (n - 1) n = 1 ∧
  (forall factor, factor ∈ factors ->
    powMod witness ((n - 1) / factor) n ≠ 1)

def validLucas (n witness : Nat) (factors : List Nat) : Bool :=
  decide (2 <= n) && decide (n - 1 = factors.prod) &&
    factors.all trialPrime &&
    decide (powMod witness (n - 1) n = 1) &&
    factors.all (fun factor =>
      decide (powMod witness ((n - 1) / factor) n ≠ 1))

theorem valid_lucas_iff (n witness : Nat) (factors : List Nat) :
    validLucas n witness factors = true <-> Conditions n witness factors := by
  simp [validLucas, Conditions, Bool.and_eq_true, List.all_eq_true]
  tauto

theorem valid_lucas_prime (n witness : Nat) (factors : List Nat)
    (accepted : validLucas n witness factors = true) : n.Prime := by
  obtain ⟨large, product, factorTests, full, lower⟩ :=
    (valid_lucas_iff n witness factors).mp accepted
  apply prime_of_lucas_factorization n witness factors product
  · intro factor member
    exact (trial_prime_iff factor).mp (factorTests factor member)
  · exact (residue_test_iff n witness (n - 1) large).mp full
  · intro factor member equal
    exact lower factor member
      ((residue_test_iff n witness ((n - 1) / factor) large).mpr equal)

theorem valid_pair_primes (p q witness : Nat)
    (pFactors qFactors : List Nat)
    (left : validLucas p witness pFactors = true)
    (right : validLucas q witness qFactors = true) :
    p.Prime ∧ q.Prime := by
  exact ⟨valid_lucas_prime p witness pFactors left,
    valid_lucas_prime q witness qFactors right⟩

end Cryptopals.PracticalLucasAdmission61
