import Reliability
import Mathlib.Order.Interval.Finset.Nat
import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Linarith

/-!
Challenge 39: the finite arithmetic after a quantitative prime-density premise.
The density premise is about the *actual* 1024-bit, e = 3 candidate map,
not a claim that Miller--Rabin creates primes. It must be discharged from
an explicit prime-counting theorem before this becomes an unconditional
fresh-key guarantee. The fixed-key Cryptopals answer does not use it.
-/

namespace Cryptopals.Rsa39PrimeBudget

open Cryptopals.Reliability

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

/-- The mathematical value of the source's top-bit/bottom-bit forcing, after
discarding those two bits of a uniform 1024-bit draw. -/
def candidate (core : Fin (2^1022)) : Nat := 2^1023 + 2 * core.val + 1

theorem candidate_in_range (core : Fin (2^1022)) :
    2^1023 ≤ candidate core ∧ candidate core < 2^1024 := by
  have h := core.isLt
  unfold candidate
  constructor <;> omega

theorem candidate_odd (core : Fin (2^1022)) : candidate core % 2 = 1 := by
  unfold candidate
  omega

theorem candidate_injective : Function.Injective candidate := by
  intro a b equality
  apply Fin.ext
  unfold candidate at equality
  omega

/-- Every odd integer in the source interval has exactly one 1022-bit core.
Together with injectivity this makes the forced-bit sampler's four-to-one
map from raw words precise. -/
theorem candidate_surjective_on_odd (p : Nat)
    (hLower : 2^1023 ≤ p) (hUpper : p < 2^1024) (hOdd : p % 2 = 1) :
    ∃ core : Fin (2^1022), candidate core = p := by
  have hPowLow : 2^1023 = 2 * 2^1022 := by decide
  have hPowHigh : 2^1024 = 4 * 2^1022 := by decide
  let value := (p - 2^1023 - 1) / 2
  have hValue : value < 2^1022 := by
    dsimp [value]
    omega
  refine ⟨⟨value, hValue⟩, ?_⟩
  dsimp [candidate, value]
  omega

/-- A coarse prime-population consequence sufficient for the key-pair loop.
`a` counts eligible primes in the upper quarter of the bit interval and `b`
counts those above two thirds. Every ordered pair in `A×B ∪ B×A`, except
its diagonal, has a full-width product and distinct factors. This theorem
only proves the count arithmetic; deriving its two interval counts from the
published theta bound remains a separate obligation. -/
theorem accepted_pair_fraction
    (n a b : ℤ)
    (hn : 100 ≤ n)
    (ha : 49 * n ≤ 100 * a)
    (hb : 65 * n ≤ 100 * b)
    (hab : a ≤ b)
    (hbn : b ≤ n) :
    3 * n^2 ≤ 8 * (2 * a * b - a^2 - a) := by
  have ha0 : 0 ≤ 100 * a - 49 * n := by omega
  have hfactor : 0 ≤ 200 * b - 100 * a - 49 * n := by omega
  have hprod := mul_nonneg ha0 hfactor
  have hn0 : 0 ≤ n := by omega
  have hbnprod := mul_nonneg hn0 (sub_nonneg.mpr hb)
  have hlarge := mul_nonneg hn0 (sub_nonneg.mpr (show 0 ≤ n - 100 by omega))
  nlinarith

/-- The two convenient upper bands have a product in the top half of the
possible two-factor range. At `U = 2^1024` this supplies the 2048th bit. -/
theorem full_width_of_upper_bands (p q U : Nat)
    (hp : 3 * U ≤ 4 * p)
    (hq : 2 * U ≤ 3 * q) :
    U * U ≤ 2 * (p * q) := by
  have hprod := Nat.mul_le_mul hp hq
  nlinarith

/-- The host samples a uniform 1024-bit word and forces its top and bottom
bits. A prime candidate has success probability at least `1/800` when the
population of `p ≡ 2 (mod 3)` primes in `[2^1023, 2^1024)` meets the stated
finite count. This numerical premise is supported by the explicit
arithmetic-progression bound of Bennett--Martin--O'Bryant--Rechnitzer;
the prime-counting-to-integer bridge is tracked separately. -/
def primeCores : Finset (Fin (2^1022)) :=
  (Finset.univ : Finset (Fin (2^1022))).filter
    (fun core => Nat.Prime (candidate core) ∧ candidate core % 3 = 2)

def PrimePopulationLowerBound : Prop :=
  800 * primeCores.card ≥ 2^1022

/-- One block of 2048 independent attempts loses by at most 1/8. -/
theorem prime_block_2048 : MeetsFailureBound 799 800 2048 3 := by
  unfold MeetsFailureBound
  decide +kernel

/-- The source's 2^17-candidate budget reduces the prime-search exhaustion
probability to at most 2^-192, provided each fresh candidate has conditional
success probability at least 1/800. -/
theorem prime_search_131072 : MeetsFailureBound 799 800 (2^17) 192 := by
  have block := prime_block_2048
  unfold MeetsFailureBound at block ⊢
  have repeated := Nat.pow_le_pow_left block 64
  simpa only [mul_pow, ← pow_mul, show 2048 * 64 = 2^17 by decide,
    show 3 * 64 = 192 by decide] using repeated

/-- Even if all 256 key-pair rounds execute, there are at most 512 bounded
prime searches. The elementary union bound leaves a large margin. -/
theorem all_prime_searches : MeetsUnionBound 512 799 800 (2^17) 183 := by
  unfold MeetsUnionBound
  have h := prime_search_131072
  unfold MeetsFailureBound at h
  have allocation : 512 * 2^183 ≤ 2^192 := by decide
  calc
    512 * 799 ^ (2^17) * 2^183 =
        (512 * 2^183) * 799 ^ (2^17) := by ac_rfl
    _ ≤ 2^192 * 799 ^ (2^17) :=
        Nat.mul_le_mul_right _ allocation
    _ ≤ 800 ^ (2^17) := by simpa only [Nat.mul_comm] using h

/-- The host tests no more than 2^27 candidates/rechecks; 80 independent
Miller--Rabin witnesses give the standard `4^-80` strong-liar bound. -/
theorem all_miller_rabin_batches : MeetsUnionBound (2^27) 1 4 80 133 := by
  unfold MeetsUnionBound
  decide

/-- If an otherwise correct fresh pair has conditional acceptance at least
3/8 (including full modulus width and distinctness), 256 pair rounds give
an exhaustion tail at most 2^-160. -/
theorem pair_block_16 : MeetsFailureBound 5 8 16 10 := by
  unfold MeetsFailureBound
  decide

theorem pair_search_256 : MeetsFailureBound 5 8 256 160 := by
  have block := pair_block_16
  unfold MeetsFailureBound at block ⊢
  have repeated := Nat.pow_le_pow_left block 16
  simpa only [mul_pow, ← pow_mul] using repeated

/-- A 256-try unbiased integer sampler can reject every draw with probability
at most 2^-256. This counts all candidate and 80-witness sample calls. -/
theorem all_uniform_samplers : MeetsUnionBound (2^34) 1 2 256 222 := by
  unfold MeetsUnionBound
  decide

/-- Four explicitly separated failure events leave the total below 2^-128.
These are arithmetic bounds; the population, independence, conditional-pair
and strong-liar premises are visible in the surrounding model. -/
theorem four_failure_allocations :
    (1 : Rat) / 2^183 + 1 / 2^133 + 1 / 2^160 + 1 / 2^222 < 1 / 2^128 := by
  norm_num

end Cryptopals.Rsa39PrimeBudget
