import P256CurveParameters

set_option autoImplicit false

/-! Complete cached Lucas certificate for the scalar order. Discovery
software is untrusted; all recursive factors and powers are kernel checked. -/
namespace Cryptopals.P256OrderPrime

open PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_3969899 : (3969899 : Nat).Prime := by
  apply prime_of_lucas_factorization 3969899 2
    [2, 19, 104471]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_9350987 : (9350987 : Nat).Prime := by
  apply prime_of_lucas_factorization 9350987 2
    [2, 17, 229, 1201]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_187019741 : (187019741 : Nat).Prime := by
  apply prime_of_lucas_factorization 187019741 2
    [2, 2, 5, 9350987]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_9350987
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_191039911 : (191039911 : Nat).Prime := by
  apply prime_of_lucas_factorization 191039911 3
    [2, 3, 5, 41, 155317]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_311245691 : (311245691 : Nat).Prime := by
  apply prime_of_lucas_factorization 311245691 2
    [2, 5, 7, 17, 29, 29, 311]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_622491383 : (622491383 : Nat).Prime := by
  apply prime_of_lucas_factorization 622491383 5
    [2, 311245691]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl
    all_goals first
      | exact prime_311245691
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_1002328039319 : (1002328039319 : Nat).Prime := by
  apply prime_of_lucas_factorization 1002328039319 19
    [2, 126241, 3969899]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals first
      | exact prime_3969899
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_208150935158385979 : (208150935158385979 : Nat).Prime := by
  apply prime_of_lucas_factorization 208150935158385979 2
    [2, 3, 11, 43, 127, 3023, 191039911]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_191039911
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_2624747550333869278416773953 : (2624747550333869278416773953 : Nat).Prime := by
  apply prime_of_lucas_factorization 2624747550333869278416773953 7
    [2, 2, 2, 2, 2, 2, 3, 3, 1297, 16879, 208150935158385979]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_208150935158385979
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_115792089210356248762697446949407573529996955224135760342422259061068512044369 : (115792089210356248762697446949407573529996955224135760342422259061068512044369 : Nat).Prime := by
  apply prime_of_lucas_factorization 115792089210356248762697446949407573529996955224135760342422259061068512044369 7
    [2, 2, 2, 2, 3, 71, 131, 373, 3407, 17449, 38189, 1002328039319, 187019741, 622491383, 2624747550333869278416773953]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_187019741
      | exact prime_622491383
      | exact prime_1002328039319
      | exact prime_2624747550333869278416773953
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem order_prime : P256CurveParameters.order.Prime := prime_115792089210356248762697446949407573529996955224135760342422259061068512044369

end Cryptopals.P256OrderPrime
