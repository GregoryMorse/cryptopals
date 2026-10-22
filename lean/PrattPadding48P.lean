import PrattPadding48Q

/-!
The alternate, completely certified 384-bit Challenge 48 teaching factor.
Its predecessor consists only of prime factors already certified for Q.
The repeated factor 2 is explicit; Lean checks the full product and every
Lucas residue independently of the candidate search that found it.
-/

namespace Cryptopals.PrattPadding48P

open Cryptopals.PrattField
open Cryptopals.PrattPadding48

private def factors : List Nat := List.replicate 51 2 ++
  [20230361, 134448277, 918075907241, 4571241419,
    1436645192047909774592241757085263435024473119044671611813932423]

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem certified_p_prime :
    (36927586556731764634570850957468772658742610872233436046785346215665201055915891635373884268634063771934530262269953 : Nat).Prime := by
  apply prime_of_lucas_factorization
    36927586556731764634570850957468772658742610872233436046785346215665201055915891635373884268634063771934530262269953
    3 factors
  · decide +kernel
  · intro q hq
    simp only [factors, List.mem_append, List.mem_replicate,
      List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with ⟨_, rfl⟩ | rfl | rfl | rfl | rfl | rfl
    · exact Nat.prime_two
    · exact prime_20230361
    · exact prime_134448277
    · exact prime_918075907241
    · exact prime_4571241419
    · exact prime_1436645192047909774592241757085263435024473119044671611813932423
  · decide +kernel
  · intro q hq
    simp only [factors, List.mem_append, List.mem_replicate,
      List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with ⟨_, rfl⟩ | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

end Cryptopals.PrattPadding48P
