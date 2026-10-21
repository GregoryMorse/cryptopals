import Mathlib.FieldTheory.Finite.Extension
import Mathlib.Tactic

/-! Exact equal-degree certification without factoring the modular fiber.
The host checks Frobenius^r X = X and excludes fixed roots at r/q for
every prime divisor q of r. These conditions imply that every irreducible
factor has degree r, rather than only that the degrees have lcm r.
The manual quotient/composition implementation is a separate refinement.
-/
namespace Cryptopals.SEAAtkinFactorDegree

open Polynomial

theorem divisor_eq_of_prime_quotient_exclusion (degree n : Nat)
    (divides : degree ∣ n)
    (excludes : ∀ q : Nat, Nat.Prime q → q ∣ n → ¬ degree ∣ n/q) : degree = n := by
  obtain ⟨k, equal⟩ := divides
  by_cases one : k = 1
  · simpa [one] using equal.symm
  · obtain ⟨q, prime, dividesK⟩ := Nat.exists_prime_and_dvd one
    have dividesN : q ∣ n := by rw [equal]; exact dvd_mul_of_dvd_right dividesK _
    apply False.elim
    apply excludes q prime dividesN
    apply (Nat.dvd_div_iff_mul_dvd dividesN).mpr
    rw [equal]
    simpa [Nat.mul_comm] using Nat.mul_dvd_mul_left degree dividesK

theorem every_irreducible_factor_has_degree {F : Type*} [Field F] [Finite F] [DecidableEq F]
    (fiber : F[X]) (r : Nat)
    (period : fiber ∣ X^(Nat.card F)^r-X)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ r →
      IsUnit (EuclideanDomain.gcd fiber (X^(Nat.card F)^(r/q)-X)))
    (factor : F[X]) (irreducible : Irreducible factor) (divides : factor ∣ fiber) :
    factor.natDegree = r := by
  apply divisor_eq_of_prime_quotient_exclusion factor.natDegree r
  · exact irreducible.natDegree_dvd_of_dvd_X_pow_card_pow_sub_X (divides.trans period)
  · intro q prime dividesR dividesDegree
    have dividesPower := irreducible.natDegree_dvd_iff_dvd_X_pow_card_pow_sub_X.mp
      dividesDegree
    have unit : IsUnit factor := isUnit_of_dvd_unit
      (EuclideanDomain.dvd_gcd divides dividesPower) (proper q prime dividesR)
    exact irreducible.not_isUnit unit

theorem checked_remainder_supplies_period {F : Type*} [Field F]
    (fiber : F[X]) (r : Nat)
    (observed : (X^(Nat.card F)^r) % fiber = X % fiber) :
    fiber ∣ X^(Nat.card F)^r-X := by
  rw [← EuclideanDomain.mod_eq_zero]
  rw [Polynomial.sub_mod, observed, sub_self]

theorem checked_frobenius_equal_degree {F : Type*} [Field F] [Finite F] [DecidableEq F]
    (fiber : F[X]) (r : Nat)
    (observed : (X^(Nat.card F)^r) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ r →
      IsUnit (EuclideanDomain.gcd fiber (X^(Nat.card F)^(r/q)-X))) :
    ∀ factor : F[X], Irreducible factor → factor ∣ fiber → factor.natDegree = r := by
  exact every_irreducible_factor_has_degree fiber r
    (checked_remainder_supplies_period fiber r observed) proper

/-- If a proper-suborder gcd is nonunit, it contains an irreducible
factor whose degree is smaller than the current order. Rejecting at this
point cannot hide an equal-degree answer at a later order. The hosts have
already checked earlier orders before taking their early `None` branch. -/
theorem failed_proper_check_excludes_later_equal_degree
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    (fiber : F[X]) (fiberNonzero : fiber ≠ 0)
    (r s q : Nat) (rPositive : 0 < r)
    (prime : Nat.Prime q) (dividesR : q ∣ r) (later : r ≤ s)
    (failed : ¬ IsUnit (EuclideanDomain.gcd fiber
      (X ^ (Nat.card F) ^ (r / q) - X)))
    (laterEqualDegree : ∀ factor : F[X],
      Irreducible factor → factor ∣ fiber → factor.natDegree = s) : False := by
  let target : F[X] := X ^ (Nat.card F) ^ (r / q) - X
  have gcdNonzero : EuclideanDomain.gcd fiber target ≠ 0 := by
    intro zero
    exact fiberNonzero (EuclideanDomain.gcd_eq_zero_iff.mp zero).1
  obtain ⟨factor, irreducible, dividesGcd⟩ :=
    WfDvdMonoid.exists_irreducible_factor failed gcdNonzero
  have dividesFiber : factor ∣ fiber :=
    dividesGcd.trans (EuclideanDomain.gcd_dvd_left fiber target)
  have dividesTarget : factor ∣ target :=
    dividesGcd.trans (EuclideanDomain.gcd_dvd_right fiber target)
  have degreeDivides : factor.natDegree ∣ r / q :=
    irreducible.natDegree_dvd_of_dvd_X_pow_card_pow_sub_X dividesTarget
  have quotientPositive : 0 < r / q :=
    Nat.div_pos (Nat.le_of_dvd rPositive dividesR) prime.pos
  have degreeSmall : factor.natDegree ≤ r / q :=
    Nat.le_of_dvd quotientPositive degreeDivides
  have quotientSmall : r / q < r :=
    Nat.div_lt_self rPositive prime.one_lt
  have degreeLater := laterEqualDegree factor irreducible dividesFiber
  omega

end Cryptopals.SEAAtkinFactorDegree
