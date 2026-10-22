import PrattField

/-! Recursive Lucas certificates for the Challenge 47 fixture factors. -/
namespace Cryptopals.PrattPadding47

open Cryptopals.PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_1615253 : (1615253 : Nat).Prime := by
  apply prime_of_lucas_factorization 1615253 2 [2, 2, 43, 9391]
  · decide +kernel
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
theorem prime_2082737 : (2082737 : Nat).Prime := by
  apply prime_of_lucas_factorization 2082737 3 [2, 2, 2, 2, 130171]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_5450101 : (5450101 : Nat).Prime := by
  apply prime_of_lucas_factorization 5450101 2 [2, 2, 3, 5, 5, 37, 491]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_87201617 : (87201617 : Nat).Prime := by
  apply prime_of_lucas_factorization 87201617 3 [2, 2, 2, 2, 5450101]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_5450101 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_248023231 : (248023231 : Nat).Prime := by
  apply prime_of_lucas_factorization 248023231 3 [2, 3, 5, 7, 13, 47, 1933]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_3413668381 : (3413668381 : Nat).Prime := by
  apply prime_of_lucas_factorization 3413668381 2 [2, 2, 3, 5, 4813, 11821]
  · decide +kernel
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
theorem prime_8008466021827 : (8008466021827 : Nat).Prime := by
  apply prime_of_lucas_factorization 8008466021827 2 [2, 3, 17, 23, 3413668381]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_3413668381 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_11683382319487 : (11683382319487 : Nat).Prime := by
  apply prime_of_lucas_factorization 11683382319487 3 [2, 3, 3, 2617, 248023231]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_248023231 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_384406369047697 : (384406369047697 : Nat).Prime := by
  apply prime_of_lucas_factorization 384406369047697 5 [2, 2, 2, 2, 3, 8008466021827]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_8008466021827 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_223806871712092973 : (223806871712092973 : Nat).Prime := by
  apply prime_of_lucas_factorization 223806871712092973 2 [2, 2, 4789, 11683382319487]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals first | exact prime_11683382319487 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_268166855728463428208393 : (268166855728463428208393 : Nat).Prime := by
  apply prime_of_lucas_factorization 268166855728463428208393 3 [2, 2, 2, 87201617, 384406369047697]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_87201617 | exact prime_384406369047697 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_13675436974728720984915209429 : (13675436974728720984915209429 : Nat).Prime := by
  apply prime_of_lucas_factorization 13675436974728720984915209429 2 [2, 2, 11, 19, 61, 268166855728463428208393]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_268166855728463428208393 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_4381990081587251666123406343238461 : (4381990081587251666123406343238461 : Nat).Prime := by
  apply prime_of_lucas_factorization 4381990081587251666123406343238461 2 [2, 2, 3, 5, 97, 2082737, 1615253, 223806871712092973]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_1615253 | exact prime_2082737 | exact prime_223806871712092973 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_255850293209732429486113666642217348801 : (255850293209732429486113666642217348801 : Nat).Prime := by
  apply prime_of_lucas_factorization 255850293209732429486113666642217348801 6 [2, 2, 2, 2, 2, 2, 5, 5, 11, 13, 81769, 13675436974728720984915209429]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_13675436974728720984915209429 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_294907932490822037130105246899948425301 : (294907932490822037130105246899948425301 : Nat).Prime := by
  apply prime_of_lucas_factorization 294907932490822037130105246899948425301 2 [2, 2, 5, 5, 673, 4381990081587251666123406343238461]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_4381990081587251666123406343238461 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

end Cryptopals.PrattPadding47
