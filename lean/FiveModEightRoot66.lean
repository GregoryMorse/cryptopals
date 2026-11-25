import Mathlib.NumberTheory.LegendreSymbol.Basic
import Mathlib.Tactic

set_option autoImplicit false
set_option maxRecDepth 10000

/-! A short square-root route for primes congruent to five modulo eight. The
correction factor is an explicit premise, later certified for the recorded
curve prime. -/
namespace Cryptopals.FiveModEightRoot66

def rootCandidate (p k : Nat) (value correction : ZMod p) : ZMod p :=
  let first := value ^ (k + 1)
  if first * first = value then first else first * correction

/-- Euler's criterion and the correction-square identity make the branch
sound for every square, including zero. -/
theorem root_candidate_sound (p k : Nat) [Fact p.Prime]
    (decomposition : p = 8 * k + 5)
    (correction : ZMod p)
    (correctionSquare : correction * correction = -1)
    (value : ZMod p)
    (square : ∃ root : ZMod p, root * root = value) :
    rootCandidate p k value correction *
      rootCandidate p k value correction = value := by
  by_cases zero : value = 0
  · subst value
    simp [rootCandidate, pow_succ]
  have half : p / 2 = 4 * k + 2 := by omega
  obtain ⟨source, sourceSquare⟩ := square
  have euler : value ^ (4 * k + 2) = 1 := by
    simpa only [half] using
      (ZMod.euler_criterion p zero).mp
        (⟨source, sourceSquare.symm⟩ : IsSquare value)
  have middleSquare :
      (value ^ (2 * k + 1)) * (value ^ (2 * k + 1)) = 1 := by
    have exponent : (2 * k + 1) * 2 = 4 * k + 2 := by omega
    have power : (value ^ (2 * k + 1)) ^ 2 = 1 := by
      rw [← pow_mul, exponent]
      exact euler
    simpa only [pow_two] using power
  let middle : ZMod p := value ^ (2 * k + 1)
  have middleSigns : middle = 1 ∨ middle = -1 := by
    have product : (middle - 1) * (middle + 1) = 0 := by
      calc
        _ = middle * middle - 1 := by ring
        _ = 0 := by rw [middleSquare]; ring
    rcases mul_eq_zero.mp product with low | high
    · exact Or.inl (sub_eq_zero.mp low)
    · right
      calc
        middle = middle + 1 - 1 := by ring
        _ = -1 := by rw [high]; ring
  let first : ZMod p := value ^ (k + 1)
  have firstSquare : first * first = value * middle := by
    have exponent : (k + 1) * 2 = (2 * k + 1) + 1 := by omega
    calc
      _ = (value ^ (k + 1)) ^ 2 := by simp only [first, pow_two]
      _ = value ^ ((k + 1) * 2) := by rw [← pow_mul]
      _ = value ^ ((2 * k + 1) + 1) := by rw [exponent]
      _ = value * middle := by rw [pow_succ]; simp only [middle]; ring
  rcases middleSigns with one | negOne
  · have good : first * first = value := by
      rw [firstSquare, one]
      ring
    simp [rootCandidate, first, good]
  · have wrong : first * first = -value := by
      rw [firstSquare, negOne]
      ring
    have corrected : (first * correction) * (first * correction) = value := by
      calc
        _ = (first * first) * (correction * correction) := by ring
        _ = (-value) * (-1) := by rw [wrong, correctionSquare]
        _ = value := by ring
    have notGood : ¬first * first = value := by
      intro good
      have opposite : value = -value := by
        calc
          value = first * first := good.symm
          _ = -value := wrong
      have twoValue : (2 : ZMod p) * value = 0 := by
        calc
          (2 : ZMod p) * value = value - (-value) := by ring
          _ = 0 := sub_eq_zero.mpr opposite
      have twoNonzero : (2 : ZMod p) ≠ 0 := by
        intro twoZero
        have divides : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp twoZero
        have primeAtMostTwo : p ≤ 2 := Nat.le_of_dvd (by decide) divides
        omega
      exact zero ((mul_eq_zero.mp twoValue).resolve_left twoNonzero)
    simpa [rootCandidate, first, notGood] using corrected

end Cryptopals.FiveModEightRoot66
