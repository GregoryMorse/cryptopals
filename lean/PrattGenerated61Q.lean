import PrattField

set_option autoImplicit false
set_option maxRecDepth 100000
set_option maxHeartbeats 0

/-! A deterministic Lucas certificate for a prime reached by the
smooth-predecessor search. The integer is a proof witness, not a generator
input. -/
namespace Cryptopals.PrattGenerated61Q

theorem prime : (298714291371095581201817230934883732203 : Nat).Prime := by
  apply PrattField.prime_of_lucas_factorization
    298714291371095581201817230934883732203 2
    [2, 59009, 59011, 59021, 59023, 59029, 59051, 59077, 59791]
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

end Cryptopals.PrattGenerated61Q
