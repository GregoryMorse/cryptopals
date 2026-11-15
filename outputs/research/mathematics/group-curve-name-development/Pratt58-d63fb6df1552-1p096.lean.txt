import PrattField

/-! Kernel-checked recursive Lucas certificates for the published Challenge 58
    subgroup order and its complete predecessor factorization. -/
namespace Cryptopals.Pratt58

open Cryptopals.PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_403861 : (403861 : Nat).Prime := by
  apply prime_of_lucas_factorization 403861 6
    [2, 2, 3, 5, 53, 127]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_2064523 : (2064523 : Nat).Prime := by
  apply prime_of_lucas_factorization 2064523 5
    [2, 3, 47, 7321]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals first | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_330323681 : (330323681 : Nat).Prime := by
  apply prime_of_lucas_factorization 330323681 3
    [2, 2, 2, 2, 2, 5, 2064523]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_2064523 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_1981942087 : (1981942087 : Nat).Prime := by
  apply prime_of_lucas_factorization 1981942087 3
    [2, 3, 330323681]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals first | exact prime_330323681 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_2085248089 : (2085248089 : Nat).Prime := by
  apply prime_of_lucas_factorization 2085248089 13
    [2, 2, 2, 3, 3, 7, 11, 376127]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_3740935071667 : (3740935071667 : Nat).Prime := by
  apply prime_of_lucas_factorization 3740935071667 3
    [2, 3, 13, 23, 2085248089]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_2085248089 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_956631916526685241 : (956631916526685241 : Nat).Prime := by
  apply prime_of_lucas_factorization 956631916526685241 7
    [2, 2, 2, 3, 5, 2131, 3740935071667]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_3740935071667 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem subgroup_lucas_period :
    (18 : ZMod 335062023296420808191071248367701059461) ^
      (335062023296420808191071248367701059461 - 1) = 1 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_335062023296420808191071248367701059461 : (335062023296420808191071248367701059461 : Nat).Prime := by
  apply prime_of_lucas_factorization 335062023296420808191071248367701059461 18
    [2, 2, 3, 3, 5, 11, 13, 17, 403861, 1981942087, 956631916526685241]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_403861 | exact prime_1981942087 | exact prime_956631916526685241 | norm_num
  · exact subgroup_lucas_period
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

end Cryptopals.Pratt58
