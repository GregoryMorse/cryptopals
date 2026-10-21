import Mathlib.NumberTheory.LucasPrimality
import Mathlib.Data.List.Prime
import Mathlib.Tactic.NormNum.Prime

/-! Deterministic Lucas certificates for the published 128-bit field prime. -/
namespace Cryptopals.PrattField

private def fieldPrime : Nat := 233970423115425145524320034830162017933

/-- A complete factor list and Lucas witness form a deterministic primality
    certificate; the primality of smaller factors is recursive. -/
theorem prime_of_lucas_factorization (n a : Nat) (factors : List Nat)
    (hfactor : n - 1 = factors.prod)
    (hprimes : ∀ q ∈ factors, q.Prime)
    (hperiod : (a : ZMod n) ^ (n - 1) = 1)
    (hchecks : ∀ q ∈ factors, (a : ZMod n) ^ ((n - 1) / q) ≠ 1) :
    n.Prime := by
  apply lucas_primality n (a : ZMod n) hperiod
  intro q hq hdiv
  have hproduct : q ∣ factors.prod := hfactor ▸ hdiv
  have hmember : q ∈ factors :=
    mem_list_primes_of_dvd_prod hq.prime (fun r hr => (hprimes r hr).prime)
      hproduct
  exact hchecks q hmember

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_460116599 : (460116599 : Nat).Prime := by
  apply prime_of_lucas_factorization 460116599 13 [2, 43, 5350193]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_6441632387 : (6441632387 : Nat).Prime := by
  apply prime_of_lucas_factorization 6441632387 5 [2, 7, 460116599]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    · norm_num
    · norm_num
    · exact prime_460116599
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_362508457 : (362508457 : Nat).Prime := by
  apply prime_of_lucas_factorization 362508457 5
    [2, 2, 2, 3, 823, 18353]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_244025561787739511197397812601 :
    (244025561787739511197397812601 : Nat).Prime := by
  apply prime_of_lucas_factorization 244025561787739511197397812601 3
    [2, 2, 2, 5, 5, 1063, 491539, 362508457, 6441632387]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_362508457 | exact prime_6441632387 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem field_lucas_period :
    (2 : ZMod fieldPrime) ^ (fieldPrime - 1) = 1 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_field_prime : fieldPrime.Prime := by
  apply prime_of_lucas_factorization fieldPrime 2
    [2, 2, 3, 3, 3, 3, 7, 422749, 244025561787739511197397812601]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_244025561787739511197397812601 | norm_num
  · exact field_lucas_period
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem published_field_prime_literal :
    (233970423115425145524320034830162017933 : Nat).Prime := by
  simpa [fieldPrime] using published_field_prime

end Cryptopals.PrattField
