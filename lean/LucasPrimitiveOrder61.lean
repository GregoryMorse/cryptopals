import PracticalLucasAdmission61
import PrattTree

set_option autoImplicit false
set_option Elab.async false

/-! A complete Lucas factor table proves exact multiplicative order,
including for a witness supplied after deterministic candidate search. -/
namespace Cryptopals.LucasPrimitiveOrder61

open PrattTree PracticalLucasAdmission61 DuplicateRSA61TrialPrime

theorem valid_lucas_exact_order (n witness : Nat) (factors : List Nat)
    (accepted : validLucas n witness factors = true) :
    orderOf (witness : ZMod n) = n - 1 := by
  obtain ⟨large, product, factorTests, full, lower⟩ :=
    (valid_lucas_iff n witness factors).mp accepted
  apply orderOf_eq_of_pow_and_pow_div_prime (by omega)
    ((residue_test_iff n witness (n - 1) large).mp full)
  intro factor prime divides
  have factorPrimes : ∀ r ∈ factors, r.Prime := by
    intro r member
    exact (trial_prime_iff r).mp (factorTests r member)
  have member : factor ∈ factors :=
    mem_list_primes_of_dvd_prod prime.prime
      (fun r inside => (factorPrimes r inside).prime)
      (product.symm ▸ divides)
  exact (not_congr (residue_test_iff n witness ((n - 1) / factor) large)).mp
    (lower factor member)

end Cryptopals.LucasPrimitiveOrder61
