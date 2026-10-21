import PrattField

/-! Recursive Lucas certificates for the large prime components used by
    the published challenge 59 curve-order witnesses. Every factorization
    and modular exponent is checked by the Lean kernel. -/
namespace Cryptopals.PrattOrder

open Cryptopals.PrattField

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_454442507 : (454442507 : Nat).Prime := by
  apply prime_of_lucas_factorization 454442507 2
    [2, 7, 3917, 8287]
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
theorem prime_10906620169 : (10906620169 : Nat).Prime := by
  apply prime_of_lucas_factorization 10906620169 23
    [2, 2, 2, 3, 454442507]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_454442507 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_9033235497132323 : (9033235497132323 : Nat).Prime := by
  apply prime_of_lucas_factorization 9033235497132323 2
    [2, 7, 23885671, 27013313]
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
theorem prime_25760547395418096379897 : (25760547395418096379897 : Nat).Prime := by
  apply prime_of_lucas_factorization 25760547395418096379897 10
    [2, 2, 2, 3, 31, 3833, 9033235497132323]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_9033235497132323 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_29246302889428143187362802287225875743 : (29246302889428143187362802287225875743 : Nat).Prime := by
  apply prime_of_lucas_factorization 29246302889428143187362802287225875743 3
    [2, 3, 3, 5783, 10906620169, 25760547395418096379897]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_10906620169 | exact prime_25760547395418096379897 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_39726369581 : (39726369581 : Nat).Prime := by
  apply prime_of_lucas_factorization 39726369581 2
    [2, 2, 5, 23, 43, 139, 14449]
  · decide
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
theorem prime_109138087 : (109138087 : Nat).Prime := by
  apply prime_of_lucas_factorization 109138087 3
    [2, 3, 3, 37, 163871]
  · decide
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
theorem prime_27790641686532071 : (27790641686532071 : Nat).Prime := by
  apply prime_of_lucas_factorization 27790641686532071 7
    [2, 5, 4817, 18371, 31404301]
  · decide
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
theorem prime_11810604523200031240395593 : (11810604523200031240395593 : Nat).Prime := by
  apply prime_of_lucas_factorization 11810604523200031240395593 3
    [2, 2, 2, 7, 31, 31, 53, 149, 27790641686532071]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_27790641686532071 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem prime_592326813643 : (592326813643 : Nat).Prime := by
  apply prime_of_lucas_factorization 592326813643 2
    [2, 3, 10663, 9258289]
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
theorem prime_663413139201923717 : (663413139201923717 : Nat).Prime := by
  apply prime_of_lucas_factorization 663413139201923717 2
    [2, 2, 19, 14737, 592326813643]
  · decide
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_592326813643 | norm_num
  · decide +kernel
  · intro q hq
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem prime_45361 : (45361 : Nat).Prime := by norm_num

theorem prime_13799 : (13799 : Nat).Prime := by norm_num

end Cryptopals.PrattOrder

