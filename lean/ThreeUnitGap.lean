import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Tactic.Tauto
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.ThreeUnitGap

private theorem no_close_divisors (divisor first second : Nat)
    (ordered : first < second)
    (near : second < first + divisor)
    (dividesFirst : divisor ∣ first) (dividesSecond : divisor ∣ second) : False := by
  have dividesGap : divisor ∣ second - first := Nat.dvd_sub dividesSecond dividesFirst
  have positiveGap : 0 < second - first := by omega
  have lowerGap : divisor ≤ second - first := Nat.le_of_dvd positiveGap dividesGap
  omega

/-- At most one of three equally spaced terms can be divisible by each
    prime when the total span is smaller than either prime. -/
theorem three_spaced_have_unit
    (p q start step : Nat) (positive : 0 < step) (primeP : p.Prime) (primeQ : q.Prime)
    (largeP : 2 * step < p) (largeQ : 2 * step < q) :
    Nat.Coprime start (p * q) ∨
      Nat.Coprime (start + step) (p * q) ∨
      Nat.Coprime (start + 2 * step) (p * q) := by
  have coprimeOfNoDivisor (value : Nat)
      (none : ¬(p ∣ value ∨ q ∣ value)) :
      Nat.Coprime value (p * q) := by
    have cp : Nat.Coprime value p :=
      Nat.coprime_comm.mp (primeP.coprime_iff_not_dvd.mpr (by tauto))
    have cq : Nat.Coprime value q :=
      Nat.coprime_comm.mp (primeQ.coprime_iff_not_dvd.mpr (by tauto))
    exact Nat.coprime_mul_iff_right.mpr ⟨cp, cq⟩
  have noPair (divisor : Nat) (large : 2 * step < divisor) :
      ¬(divisor ∣ start ∧ divisor ∣ start + step) ∧
      ¬(divisor ∣ start ∧ divisor ∣ start + 2 * step) ∧
      ¬(divisor ∣ start + step ∧ divisor ∣ start + 2 * step) := by
    constructor
    · rintro ⟨first, second⟩
      exact no_close_divisors divisor start (start + step)
        (by omega) (by omega) first second
    constructor
    · rintro ⟨first, second⟩
      exact no_close_divisors divisor start (start + 2 * step)
        (by omega) (by omega) first second
    · rintro ⟨first, second⟩
      exact no_close_divisors divisor (start + step) (start + 2 * step)
        (by omega) (by omega) first second
  have pPairs := noPair p largeP
  have qPairs := noPair q largeQ
  by_contra allBad
  have badStart : p ∣ start ∨ q ∣ start := by
    by_contra neither
    exact allBad (Or.inl (coprimeOfNoDivisor start neither))
  have badNext : p ∣ start + step ∨ q ∣ start + step := by
    by_contra neither
    exact allBad (Or.inr (Or.inl (coprimeOfNoDivisor (start + step) neither)))
  have badLast : p ∣ start + 2 * step ∨ q ∣ start + 2 * step := by
    by_contra neither
    exact allBad (Or.inr (Or.inr (coprimeOfNoDivisor (start + 2 * step) neither)))
  tauto

end Cryptopals.ThreeUnitGap
