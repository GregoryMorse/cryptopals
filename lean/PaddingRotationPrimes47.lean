import PrattField

/-! Lucas certificates for a 256-bit counterexample to a uniform budget claim.
    The witnesses only supply proof hints. The kernel checks the full
    predecessor factorization and every residue with the project Lucas lemma. -/
namespace Cryptopals.PaddingRotationPrimes47
open PrattField

set_option maxRecDepth 100000
set_option maxHeartbeats 4000000

private theorem prime_1060867 : (1060867 : Nat).Prime := by
  apply prime_of_lucas_factorization 1060867 3 [2, 3, 3, 58937]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_14991186011 : (14991186011 : Nat).Prime := by
  apply prime_of_lucas_factorization 14991186011 2 [2, 5, 19, 1289, 61211]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_680303392553 : (680303392553 : Nat).Prime := by
  apply prime_of_lucas_factorization 680303392553 3 [2, 2, 2, 7, 41, 61, 109, 44563]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_2989887051627128957 : (2989887051627128957 : Nat).Prime := by
  apply prime_of_lucas_factorization 2989887051627128957 2 [2, 2, 47, 1060867, 14991186011]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_1060867 | exact prime_14991186011 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_60271877321189609250001061 : (60271877321189609250001061 : Nat).Prime := by
  apply prime_of_lucas_factorization 60271877321189609250001061 2 [2, 2, 5, 13, 23, 3371, 2989887051627128957]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_2989887051627128957 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_794883501902073012066541333 : (794883501902073012066541333 : Nat).Prime := by
  apply prime_of_lucas_factorization 794883501902073012066541333 22 [2, 2, 3, 3, 3, 11, 13, 101, 139, 2153, 2503, 680303392553]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_680303392553 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_2031706333191660577381838316321341 : (2031706333191660577381838316321341 : Nat).Prime := by
  apply prime_of_lucas_factorization 2031706333191660577381838316321341 2 [2, 2, 5, 7, 18257, 794883501902073012066541333]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_794883501902073012066541333 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

private theorem prime_5739739456430007367702656539885167 : (5739739456430007367702656539885167 : Nat).Prime := by
  apply prime_of_lucas_factorization 5739739456430007367702656539885167 3 [2, 3, 11, 641, 2251, 60271877321189609250001061]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_60271877321189609250001061 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem primeQ : (255211775190703847597530920389454065489 : Nat).Prime := by
  apply prime_of_lucas_factorization 255211775190703847597530920389454065489 3 [2, 2, 2, 2, 7, 397, 5739739456430007367702656539885167]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_5739739456430007367702656539885167 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

theorem primeP : (340282366920938463463374572247396118727 : Nat).Prime := by
  apply prime_of_lucas_factorization 340282366920938463463374572247396118727 10 [2, 11, 23, 331, 2031706333191660577381838316321341]
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl
    all_goals first | exact prime_2031706333191660577381838316321341 | norm_num
  · decide +kernel
  · intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl
    all_goals decide +kernel

end Cryptopals.PaddingRotationPrimes47
