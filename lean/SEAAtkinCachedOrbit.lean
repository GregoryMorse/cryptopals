import SEAAtkinFrobeniusCache
import SEAAtkinFiberOrbit

set_option autoImplicit false

/-! The source-shaped cached Frobenius polynomial can be used directly in
the Atkin remainder and proper-suborder gcd checks. This proves root-orbit
correctness without replacing the cache by an idealized power polynomial. -/
namespace Cryptopals.SEAAtkinCachedOrbit

open Polynomial SEAAtkinFrobeniusCache

noncomputable def cachedPower {F : Type*} [Field F] [Fintype F]
    (fiber : F[X]) (iterations : Nat) : F[X] :=
  scanBits fiber 0 iterations.bits X

private theorem aeval_ne_both_zero_of_unit_gcd {F K : Type*}
    [Field F] [DecidableEq F] [Field K] [Algebra F K]
    (fiber target : F[X]) (root : K)
    (unit : IsUnit (EuclideanDomain.gcd fiber target))
    (fiberZero : aeval root fiber = 0) :
    aeval root target ≠ 0 := by
  intro targetZero
  have gcdZero : aeval root (EuclideanDomain.gcd fiber target) = 0 := by
    rw [EuclideanDomain.gcd_eq_gcd_ab]
    simp [fiberZero, targetZero]
  exact (unit.map (aeval root).toRingHom).ne_zero gcdZero

theorem checked_cached_root_has_exact_frobenius_orbit
    {F K : Type*} [Field F] [Fintype F] [DecidableEq F]
    [Field K] [Algebra F K]
    (fiber : F[X]) (root : K) (r : Nat)
    (rootOfFiber : aeval root fiber = 0)
    (observed : (cachedPower fiber r) %ₘ fiber = X %ₘ fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ r →
      IsUnit (EuclideanDomain.gcd fiber (cachedPower fiber (r / q) - X))) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card F) root = r := by
  let frobenius : K → K := fun x => x ^ Nat.card F
  have fixed : Function.IsPeriodicPt frobenius r root := by
    apply (SEAAtkinFiberOrbit.frobenius_period_iff_power root r).2
    have evaluated := congrArg (aeval root) observed
    rw [aeval_modByMonic_eq_self_of_root rootOfFiber,
      aeval_modByMonic_eq_self_of_root rootOfFiber] at evaluated
    simpa [cachedPower, cached_frobenius_at_root fiber r root rootOfFiber]
      using evaluated
  apply SEAAtkinFactorDegree.divisor_eq_of_prime_quotient_exclusion
    (Function.minimalPeriod frobenius root) r fixed.minimalPeriod_dvd
  intro q prime divides shorter
  have smallerFixed : Function.IsPeriodicPt frobenius (r / q) root :=
    Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr shorter
  have smallerPower :=
    (SEAAtkinFiberOrbit.frobenius_period_iff_power root (r / q)).1 smallerFixed
  have cachedZero : aeval root (cachedPower fiber (r / q) - X) = 0 := by
    simpa [cachedPower, cached_frobenius_at_root fiber (r / q) root rootOfFiber,
      sub_eq_zero]
      using smallerPower
  exact (aeval_ne_both_zero_of_unit_gcd fiber
    (cachedPower fiber (r / q) - X) root (proper q prime divides) rootOfFiber)
    cachedZero

end Cryptopals.SEAAtkinCachedOrbit
