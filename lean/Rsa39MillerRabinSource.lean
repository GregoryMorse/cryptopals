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

theorem splitTwos_even_has_step (value : Nat)
    (hPositive : 0 < value) (hEven : value % 2 = 0) :
    0 < (splitTwos value).2 := by
  have hZero : value ≠ 0 := by omega
  rw [splitTwos_even_step value hZero hEven]
  omega

/-- The host tests `shifts - 1` repeated squares after the initial
modular exponentiation. Each square is reduced before comparison. -/
def acceptsSquareChain (modulus value : Nat) : Nat → Bool
  | 0 => false
  | fuel + 1 =>
      let squared := value * value % modulus
      squared == modulus - 1 || acceptsSquareChain modulus squared fuel

def squareIter (modulus value : Nat) : Nat → Nat
  | 0 => value
  | count + 1 =>
      let previous := squareIter modulus value count
      previous * previous % modulus

theorem squareIter_from_first_square (modulus value count : Nat) :
    squareIter modulus (value * value % modulus) count =
      squareIter modulus value (count + 1) := by
  induction count with
  | zero => rfl
  | succ count ih =>
      simp only [squareIter]
      rw [ih]
      rfl

/-- Every value inspected by the source's repeated-square loop is the
corresponding `2^count` modular power of its initial residue. -/
theorem squareIter_eq_powMod (modulus value count : Nat)
    (hReduced : value < modulus) :
    squareIter modulus value count =
      powMod value (2^count) modulus := by
  induction count with
  | zero =>
      simp only [squareIter, pow_zero, powMod_eq, pow_one]
      exact (Nat.mod_eq_of_lt hReduced).symm
  | succ count ih =>
      calc
        squareIter modulus value (count + 1) =
            (squareIter modulus value count) ^ 2 % modulus := by
          simp only [squareIter, pow_two]
        _ = (powMod value (2^count) modulus) ^ 2 % modulus :=
          congrArg (fun residue => residue ^ 2 % modulus) ih
        _ = powMod (powMod value (2^count) modulus) 2 modulus := by
          exact (powMod_eq (powMod value (2^count) modulus)
            2 modulus).symm
        _ = powMod value (2^count * 2) modulus := by
          rw [nested_power]
        _ = powMod value (2^(count + 1)) modulus := by
          rw [pow_succ]

theorem squareIter_eq_power_of_initial (modulus basis exponent count : Nat)
    (hModulus : 0 < modulus) :
    squareIter modulus (powMod basis exponent modulus) count =
      powMod basis (exponent * 2^count) modulus := by
  rw [squareIter_eq_powMod modulus
    (powMod basis exponent modulus) count
    (powMod_bound basis exponent modulus hModulus)]
  exact nested_power basis exponent (2^count) modulus

/-- The short-circuit square chain checks the powers with exponents
`2^1` through `2^fuel`, inclusive. -/
theorem acceptsSquareChain_iff (modulus value fuel : Nat) :
    acceptsSquareChain modulus value fuel = true ↔
      ∃ count : Nat, 1 ≤ count ∧ count ≤ fuel ∧
        squareIter modulus value count = modulus - 1 := by
  induction fuel generalizing value with
  | zero => simp [acceptsSquareChain]
  | succ fuel ih =>
      rw [acceptsSquareChain]
      simp only [Bool.or_eq_true, beq_iff_eq]
      constructor
      · intro h
        rcases h with hFirst | hLater
        · exact ⟨1, by omega, by omega, hFirst⟩
        · obtain ⟨count, hPositive, hBound, hEqual⟩ :=
            (ih (value * value % modulus)).mp hLater
          refine ⟨count + 1, by omega, by omega, ?_⟩
          rw [← squareIter_from_first_square]
          exact hEqual
      · rintro ⟨count, hPositive, hBound, hEqual⟩
        by_cases hOne : count = 1
        · left
          subst count
          exact hEqual
        · right
          apply (ih (value * value % modulus)).2
          refine ⟨count - 1, by omega, by omega, ?_⟩
          rw [squareIter_from_first_square]
          simpa only [Nat.sub_add_cancel (by omega : 1 ≤ count)]
            using hEqual

def witnessPass (modulus basis : Nat) : Bool :=
  let reduced := basis % modulus
  if reduced == 0 then true
  else
    let parts := splitTwos (modulus - 1)
    let initial := powMod reduced parts.1 modulus
    initial == 1 || initial == modulus - 1 ||
      acceptsSquareChain modulus initial (parts.2 - 1)

/-- The mathematical strong probable-prime predicate on nonzero residue
bases, including the exact bases sampled by the host. The first disjunct is the initial `d`th power; the
second includes `count = 0` for the initial `n-1` check. -/
def strongPass (modulus basis : Nat) : Prop :=
  let parts := splitTwos (modulus - 1)
  powMod basis parts.1 modulus = 1 ∨
    ∃ count : Nat, count < parts.2 ∧
      powMod basis (parts.1 * 2^count) modulus = modulus - 1

theorem witnessPass_iff_strongPass (modulus basis : Nat)
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hLower : 1 ≤ basis) (hUpper : basis ≤ modulus - 1) :
    witnessPass modulus basis = true ↔ strongPass modulus basis := by
  have hBasisLt : basis < modulus := by omega
  have hReduced : basis % modulus = basis :=
    Nat.mod_eq_of_lt hBasisLt
  have hNonzero : basis ≠ 0 := by omega
  have hMinusPositive : 0 < modulus - 1 := by omega
  have hMinusEven : (modulus - 1) % 2 = 0 := by omega
  have hSteps : 0 < (splitTwos (modulus - 1)).2 :=
    splitTwos_even_has_step (modulus - 1)
      hMinusPositive hMinusEven
  simp only [witnessPass, strongPass, hReduced]
  simp only [beq_iff_eq, hNonzero, ite_false, Bool.or_eq_true]
  rw [acceptsSquareChain_iff]
  constructor
  · rintro ((hOne | hMinus) | ⟨count, hPositive, hBound, hSquare⟩)
    · exact Or.inl hOne
    · exact Or.inr ⟨0, hSteps, by simpa using hMinus⟩
    · refine Or.inr ⟨count, by omega, ?_⟩
      rw [← squareIter_eq_power_of_initial modulus basis
        (splitTwos (modulus - 1)).1 count (by omega)]
      exact hSquare
  · rintro (hOne | ⟨count, hCount, hPower⟩)
    · exact Or.inl (Or.inl hOne)
    · by_cases hZero : count = 0
      · subst count
        exact Or.inl (Or.inr (by simpa using hPower))
      · exact Or.inr
          ⟨count, by omega, by omega, by
            rw [squareIter_eq_power_of_initial modulus basis
              (splitTwos (modulus - 1)).1 count (by omega)]
            exact hPower⟩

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
