import PrattField

set_option autoImplicit false
set_option maxRecDepth 100000
set_option maxHeartbeats 0

/-! A deterministic Lucas certificate for a prime reached by the
smooth-predecessor search. The integer is a proof witness, not a generator
input. -/
namespace Cryptopals.PrattGenerated61P

theorem prime : (229026038579354758924179800019498449963 : Nat).Prime := by
  apply PrattField.prime_of_lucas_factorization
    229026038579354758924179800019498449963 2
    [2, 57037, 57047, 57073, 57089, 57107, 57131, 57163, 57917]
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

end Cryptopals.PrattGenerated61P
