import ModularArithmetic
import Rsa39PrimeBudget

/-!
The manual Python/C# Miller–Rabin witness computation used by Challenge 39.
This first source bridge covers stripping powers of two, modular powering,
the `n-1` square chain and the exact short-circuit branches. A quantitative
strong-liar theorem for composite 1024-bit candidates remains Round 04c.
-/

namespace Cryptopals.Rsa39MillerRabinSource

open Cryptopals.ModularArithmetic

def splitTwos (value : Nat) : Nat × Nat :=
  if hZero : value = 0 then (0, 0)
  else if hEven : value % 2 = 0 then
    let remainder := splitTwos (value / 2)
    (remainder.1, remainder.2 + 1)
  else (value, 0)
termination_by value
decreasing_by omega

theorem splitTwos_even_step (value : Nat)
    (hZero : value ≠ 0) (hEven : value % 2 = 0) :
    splitTwos value =
      ((splitTwos (value / 2)).1, (splitTwos (value / 2)).2 + 1) := by
  rw [splitTwos]
  simp [hZero, hEven]

theorem splitTwos_odd_step (value : Nat)
    (hZero : value ≠ 0) (hOdd : value % 2 ≠ 0) :
    splitTwos value = (value, 0) := by
  rw [splitTwos]
  simp [hZero, hOdd]

theorem splitTwos_factor (value : Nat) :
    value = (splitTwos value).1 * 2^(splitTwos value).2 := by
  induction value using Nat.strongRecOn with
  | ind value ih =>
      by_cases hZero : value = 0
      · subst value
        simp [splitTwos]
      · by_cases hEven : value % 2 = 0
        · have hHalf : value / 2 < value := by omega
          have hFactor := ih (value / 2) hHalf
          rw [splitTwos_even_step value hZero hEven]
          simp only [pow_succ]
          calc
            value = 2 * (value / 2) := by omega
            _ = 2 * ((splitTwos (value / 2)).1 *
                2^(splitTwos (value / 2)).2) :=
              congrArg (fun part => 2 * part) hFactor
            _ = (splitTwos (value / 2)).1 *
                (2^(splitTwos (value / 2)).2 * 2) := by ac_rfl
        · simp only [splitTwos_odd_step value hZero hEven]
          simp

theorem splitTwos_odd (value : Nat) (hPositive : 0 < value) :
    (splitTwos value).1 % 2 = 1 := by
  induction value using Nat.strongRecOn with
  | ind value ih =>
      have hZero : value ≠ 0 := by omega
      by_cases hEven : value % 2 = 0
      · have hHalf : value / 2 < value := by omega
        have hHalfPositive : 0 < value / 2 := by omega
        have hOdd := ih (value / 2) hHalf hHalfPositive
        rw [splitTwos_even_step value hZero hEven]
        exact hOdd
      · have hOdd : value % 2 = 1 := by omega
        rw [splitTwos_odd_step value hZero hEven]
        exact hOdd

/-- The host tests `shifts - 1` repeated squares after the initial
modular exponentiation. Each square is reduced before comparison. -/
def acceptsSquareChain (modulus value : Nat) : Nat → Bool
  | 0 => false
  | fuel + 1 =>
      let squared := value * value % modulus
      squared == modulus - 1 || acceptsSquareChain modulus squared fuel

def witnessPass (modulus basis : Nat) : Bool :=
  let reduced := basis % modulus
  if reduced == 0 then true
  else
    let parts := splitTwos (modulus - 1)
    let initial := powMod reduced parts.1 modulus
    initial == 1 || initial == modulus - 1 ||
      acceptsSquareChain modulus initial (parts.2 - 1)

theorem witnessPass_reduced_zero (modulus basis : Nat)
    (hZero : basis % modulus = 0) :
    witnessPass modulus basis = true := by
  simp [witnessPass, hZero]

theorem witnessPass_basis_mod (modulus basis : Nat) :
    witnessPass modulus basis =
      witnessPass modulus (basis % modulus) := by
  simp [witnessPass]

/-- A successful `random_below(n - 3)` draw becomes precisely one of the
source's Miller–Rabin bases in the closed interval `[2, n-2]`. -/
theorem sampled_basis_range (modulus sample : Nat)
    (hSample : sample < modulus - 3) :
    2 ≤ 2 + sample ∧ 2 + sample ≤ modulus - 2 := by
  omega

theorem splitTwos_twelve : splitTwos 12 = (3, 2) := by decide +kernel
theorem witnessPass_nine_two : witnessPass 9 2 = false := by decide +kernel
theorem witnessPass_thirteen_two : witnessPass 13 2 = true := by decide +kernel

end Cryptopals.Rsa39MillerRabinSource
