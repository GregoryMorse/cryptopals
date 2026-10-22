import PrattField

/-! Generated Lucas certificates. Run the generator to reproduce the
    witness search; Lean checks every arithmetic claim in the kernel. -/
namespace Cryptopals.PrattPadding48
open Cryptopals.PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_1867337 : (1867337 : Nat).Prime := by
  apply prime_of_lucas_factorization 1867337 3 [2, 2, 2, 233417]
  · decide +kernel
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

theorem prime_4089937 : (4089937 : Nat).Prime := by
  apply prime_of_lucas_factorization 4089937 5 [2, 2, 2, 2, 3, 139, 613]
  · decide +kernel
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

theorem prime_4140511 : (4140511 : Nat).Prime := by
  apply prime_of_lucas_factorization 4140511 3 [2, 3, 5, 11, 12547]
  · decide +kernel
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

theorem prime_11204023 : (11204023 : Nat).Prime := by
  apply prime_of_lucas_factorization 11204023 5 [2, 3, 1867337]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals first
      | exact prime_1867337
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_20230361 : (20230361 : Nat).Prime := by
  apply prime_of_lucas_factorization 20230361 3 [2, 2, 2, 5, 505759]
  · decide +kernel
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

theorem prime_24539623 : (24539623 : Nat).Prime := by
  apply prime_of_lucas_factorization 24539623 3 [2, 3, 4089937]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals first
      | exact prime_4089937
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_40460723 : (40460723 : Nat).Prime := by
  apply prime_of_lucas_factorization 40460723 2 [2, 20230361]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl
    all_goals first
      | exact prime_20230361
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl
    all_goals decide +kernel

theorem prime_62063971 : (62063971 : Nat).Prime := by
  apply prime_of_lucas_factorization 62063971 7 [2, 3, 5, 47, 44017]
  · decide +kernel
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

theorem prime_134448277 : (134448277 : Nat).Prime := by
  apply prime_of_lucas_factorization 134448277 2 [2, 2, 3, 11204023]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_11204023
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_223678327 : (223678327 : Nat).Prime := by
  apply prime_of_lucas_factorization 223678327 3 [2, 3, 5147, 7243]
  · decide +kernel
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

theorem prime_1416990901 : (1416990901 : Nat).Prime := by
  apply prime_of_lucas_factorization 1416990901 2 [2, 2, 3, 5, 5, 13, 23, 15797]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_4571241419 : (4571241419 : Nat).Prime := by
  apply prime_of_lucas_factorization 4571241419 2 [2, 17, 134448277]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals first
      | exact prime_134448277
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_7937519677 : (7937519677 : Nat).Prime := by
  apply prime_of_lucas_factorization 7937519677 2 [2, 2, 3, 21821, 30313]
  · decide +kernel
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

theorem prime_918075907241 : (918075907241 : Nat).Prime := by
  apply prime_of_lucas_factorization 918075907241 3 [2, 2, 2, 5, 93887, 244463]
  · decide +kernel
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

theorem prime_819267793596499680791 : (819267793596499680791 : Nat).Prime := by
  apply prime_of_lucas_factorization 819267793596499680791 7 [2, 5, 7, 89, 353, 46933, 7937519677]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_7937519677
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_1175304628851019785132163951 : (1175304628851019785132163951 : Nat).Prime := by
  apply prime_of_lucas_factorization 1175304628851019785132163951 12 [2, 3, 5, 5, 23, 223678327, 62063971, 24539623]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_223678327
      | exact prime_62063971
      | exact prime_24539623
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_434182199879883091387695505547671474132001 : (434182199879883091387695505547671474132001 : Nat).Prime := by
  apply prime_of_lucas_factorization 434182199879883091387695505547671474132001 6 [2, 2, 2, 2, 2, 5, 5, 5, 7, 4140511, 4571241419, 819267793596499680791]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_4140511
      | exact prime_4571241419
      | exact prime_819267793596499680791
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_1436645192047909774592241757085263435024473119044671611813932423 : (1436645192047909774592241757085263435024473119044671611813932423 : Nat).Prime := by
  apply prime_of_lucas_factorization 1436645192047909774592241757085263435024473119044671611813932423 6 [2, 3, 3, 7, 13, 7283, 195743, 1416990901, 434182199879883091387695505547671474132001]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_1416990901
      | exact prime_434182199879883091387695505547671474132001
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079 : (31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079 : Nat).Prime := by
  apply prime_of_lucas_factorization 31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079 13 [2, 250301, 40460723, 918075907241, 1175304628851019785132163951, 1436645192047909774592241757085263435024473119044671611813932423]
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact prime_40460723
      | exact prime_918075907241
      | exact prime_1175304628851019785132163951
      | exact prime_1436645192047909774592241757085263435024473119044671611813932423
      | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

end Cryptopals.PrattPadding48
