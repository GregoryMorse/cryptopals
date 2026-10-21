import SEAAtkinFactorDegree
import Mathlib.Dynamics.PeriodicPts.Lemmas
import Mathlib.Tactic

set_option autoImplicit false

/-! The mathematical Frobenius remainder and proper-suborder gcd checks on
an Atkin fiber certify the exact Frobenius orbit of every root in any field
extension. This does not yet identify these roots with elliptic torsion
lines; that finite-characteristic modular-fiber bridge is separate. -/
namespace Cryptopals.SEAAtkinFiberOrbit

open Polynomial

private theorem iterate_card_power {F K : Type*} [Field F] [Finite F]
    [Field K] [Algebra F K] (root : K) (n : Nat) :
    (fun x : K => x ^ Nat.card F)^[n] root = root ^ (Nat.card F) ^ n := by
  induction n with
  | zero => simp
  | succ n ih =>
      rw [Function.iterate_succ_apply', ih]
      simp only [pow_succ, pow_mul]

theorem frobenius_period_iff_power {F K : Type*} [Field F] [Finite F]
    [Field K] [Algebra F K] (root : K) (n : Nat) :
    Function.IsPeriodicPt (fun x : K => x ^ Nat.card F) n root ↔
      root ^ (Nat.card F) ^ n = root := by
  change (fun x : K => x ^ Nat.card F)^[n] root = root ↔ _
  rw [iterate_card_power]

private theorem aeval_zero_of_divides {F K : Type*} [Field F]
    [Field K] [Algebra F K] (fiber target : F[X]) (root : K)
    (zero : aeval root fiber = 0) (divides : fiber ∣ target) :
    aeval root target = 0 := by
  obtain ⟨quotient, equal⟩ := divides
  rw [equal, map_mul, zero, zero_mul]

private theorem aeval_ne_both_zero_of_unit_gcd {F K : Type*} [Field F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber target : F[X]) (root : K)
    (unit : IsUnit (EuclideanDomain.gcd fiber target))
    (zero : aeval root fiber = 0) :
    aeval root target ≠ 0 := by
  intro targetZero
  have gcdZero : aeval root (EuclideanDomain.gcd fiber target) = 0 := by
    rw [EuclideanDomain.gcd_eq_gcd_ab]
    simp [zero, targetZero]
  exact (unit.map (aeval root).toRingHom).ne_zero gcdZero

theorem root_has_exact_frobenius_orbit {F K : Type*} [Field F] [DecidableEq F]
    [Finite F] [Field K] [Algebra F K]
    (fiber : F[X]) (root : K) (r : Nat)
    (rootOfFiber : aeval root fiber = 0)
    (period : fiber ∣ X^(Nat.card F)^r-X)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ r →
      IsUnit (EuclideanDomain.gcd fiber (X^(Nat.card F)^(r/q)-X))) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card F) root = r := by
  let frobenius : K → K := fun x => x ^ Nat.card F
  have fixed : Function.IsPeriodicPt frobenius r root := by
    change frobenius^[r] root = root
    dsimp only [frobenius]
    rw [iterate_card_power]
    have evaluated := aeval_zero_of_divides fiber
      (X^(Nat.card F)^r-X) root rootOfFiber period
    exact sub_eq_zero.mp (by simpa using evaluated)
  apply SEAAtkinFactorDegree.divisor_eq_of_prime_quotient_exclusion
    (Function.minimalPeriod frobenius root) r fixed.minimalPeriod_dvd
  intro q prime divides shorter
  have smallerFixed : Function.IsPeriodicPt frobenius (r/q) root :=
    Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr shorter
  have powerZero : aeval root (X^(Nat.card F)^(r/q)-X : F[X]) = 0 := by
    change frobenius^[r/q] root = root at smallerFixed
    dsimp only [frobenius] at smallerFixed
    rw [iterate_card_power] at smallerFixed
    simpa only [map_sub, aeval_X_pow, aeval_X, sub_eq_zero] using smallerFixed
  exact (aeval_ne_both_zero_of_unit_gcd fiber
    (X^(Nat.card F)^(r/q)-X) root (proper q prime divides) rootOfFiber)
    powerZero

theorem checked_root_has_exact_frobenius_orbit {F K : Type*} [Field F] [DecidableEq F]
    [Finite F] [Field K] [Algebra F K]
    (fiber : F[X]) (root : K) (r : Nat)
    (rootOfFiber : aeval root fiber = 0)
    (observed : (X^(Nat.card F)^r) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ r →
      IsUnit (EuclideanDomain.gcd fiber (X^(Nat.card F)^(r/q)-X))) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card F) root = r := by
  exact root_has_exact_frobenius_orbit fiber root r rootOfFiber
    (SEAAtkinFactorDegree.checked_remainder_supplies_period fiber r observed)
    proper

end Cryptopals.SEAAtkinFiberOrbit
