import PrattField
import P256CarryFault

set_option autoImplicit false

/-! Cached complete recursive Lucas certificate for the actual P-256 modulus.
Discovery software supplies no premise: the kernel checks all products,
recursive prime factors and modular powers. -/
namespace Cryptopals.P256FieldPrime

open PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_6700417 : (6700417 : Nat).Prime := by
  apply prime_of_lucas_factorization 6700417 5
    [2, 2, 2, 2, 2, 2, 2, 3, 17449]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_204061199 : (204061199 : Nat).Prime := by
  apply prime_of_lucas_factorization 204061199 11
    [2, 11, 23, 107, 3769]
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
theorem prime_34282281433 : (34282281433 : Nat).Prime := by
  apply prime_of_lucas_factorization 34282281433 17
    [2, 2, 2, 3, 7, 204061199]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_204061199
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_66417393611 : (66417393611 : Nat).Prime := by
  apply prime_of_lucas_factorization 66417393611 6
    [2, 5, 53, 173, 197, 3677]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_11290956913871 : (11290956913871 : Nat).Prime := by
  apply prime_of_lucas_factorization 11290956913871 13
    [2, 5, 17, 66417393611]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_66417393611
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_46076956964474543 : (46076956964474543 : Nat).Prime := by
  apply prime_of_lucas_factorization 46076956964474543 5
    [2, 23, 18169, 78283, 704251]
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
theorem prime_774023187263532362759620327192479577272145303 : (774023187263532362759620327192479577272145303 : Nat).Prime := by
  apply prime_of_lucas_factorization 774023187263532362759620327192479577272145303 3
    [2, 3, 3, 2411, 34282281433, 11290956913871, 46076956964474543]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_34282281433
      | exact prime_11290956913871
      | exact prime_46076956964474543
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_835945042244614951780389953367877943453916927241 : (835945042244614951780389953367877943453916927241 : Nat).Prime := by
  apply prime_of_lucas_factorization 835945042244614951780389953367877943453916927241 11
    [2, 2, 2, 3, 3, 3, 5, 774023187263532362759620327192479577272145303]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_774023187263532362759620327192479577272145303
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_115792089210356248762697446949407573530086143415290314195533631308867097853951 : (115792089210356248762697446949407573530086143415290314195533631308867097853951 : Nat).Prime := by
  apply prime_of_lucas_factorization 115792089210356248762697446949407573530086143415290314195533631308867097853951 6
    [2, 3, 5, 5, 17, 257, 641, 1531, 65537, 490463, 6700417, 835945042244614951780389953367877943453916927241]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_6700417
      | exact prime_835945042244614951780389953367877943453916927241
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem field_prime : P256CarryFault.prime.Prime := by
  change (115792089210356248762697446949407573530086143415290314195533631308867097853951 : Nat).Prime
  exact prime_115792089210356248762697446949407573530086143415290314195533631308867097853951

instance prime_fact : Fact P256CarryFault.prime.Prime := ⟨field_prime⟩

theorem field_characteristic : CharP (ZMod P256CarryFault.prime) P256CarryFault.prime := inferInstance

end Cryptopals.P256FieldPrime
