import PrattField

/-! Complete Lucas certificates for the two replacement RSA primes used
by Challenge 61. The host's factor lists multiply to `p-1` exactly. -/
namespace Cryptopals.Pratt61

open Cryptopals.PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem eve_p_prime : (256506591665354626269327547665898509323 : Nat).Prime := by
  apply prime_of_lucas_factorization
    256506591665354626269327547665898509323 2
    [2, 5077, 185971, 162989, 50873, 28661, 182009, 83117, 37783]
  · decide
  · intro factor member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro factor member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem eve_q_prime : (282840698749570181558994025078942162439 : Nat).Prime := by
  apply prime_of_lucas_factorization
    282840698749570181558994025078942162439 11
    [2, 120551, 37199, 70879, 15329, 77137, 1327, 92987, 74377, 41]
  · decide
  · intro factor member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro factor member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

end Cryptopals.Pratt61
