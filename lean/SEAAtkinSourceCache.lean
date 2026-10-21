import SEAAtkinSourcePower
import SEAAtkinIntegerCompose
import SEAAtkinFrobeniusCache
import SEAAtkinFiberOrbit

set_option autoImplicit false

/-! Source-shaped low-first integer arrays for Atkin's repeated-squaring
Frobenius cache and binary selection loop. Each composition is the proved
integer Karatsuba/add/long-division Horner routine. -/
namespace Cryptopals.SEAAtkinSourceCache

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinFrobeniusCache

noncomputable def sourceTower (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) : Nat → List Int
  | 0 => SchoofTwoPower.monicArrayPowerX p modulusLow p
  | bit + 1 =>
      SEAAtkinIntegerCompose.integerCompose p modulusLow
        (sourceTower p modulusLow bit) (sourceTower p modulusLow bit)

theorem source_tower_at_root (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow : List Int)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = fiber.eraseLead)
    (fiberDenotation :
      fromCoefficients (castCoefficients p (modulusLow ++ [1])) = fiber)
    (bit : Nat) (root : K) (rootOfFiber : aeval root fiber = 0) :
    aeval root (fromCoefficients (castCoefficients p
      (sourceTower p modulusLow bit))) =
        root ^ (Nat.card (ZMod p)) ^ (2 ^ bit) := by
  induction bit generalizing root with
  | zero =>
      simpa [sourceTower] using
        SEAAtkinSourcePower.initial_frobenius_at_root p K fiber
          modulusLow monic lowLength lowDenotation root rootOfFiber
  | succ bit ih =>
      have rootOfList :
          aeval root (fromCoefficients
            (castCoefficients p (modulusLow ++ [1]))) = 0 := by
        rw [fiberDenotation]
        exact rootOfFiber
      have current := ih root rootOfFiber
      have nextRoot := frobenius_power_preserves_fiber_root fiber root
        rootOfFiber (2 ^ bit)
      have next := ih (root ^ (Nat.card (ZMod p)) ^ (2 ^ bit)) nextRoot
      rw [sourceTower,
        SEAAtkinIntegerCompose.integer_compose_at_root p K modulusLow
          (sourceTower p modulusLow bit) (sourceTower p modulusLow bit)
          root rootOfList,
        current, next]
      rw [← pow_mul]
      congr 1
      rw [pow_succ, pow_mul, pow_two]

noncomputable def sourceScanBits (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (bit : Nat) :
    List Bool → List Int → List Int
  | [], accumulator => accumulator
  | selected :: rest, accumulator =>
      sourceScanBits p modulusLow (bit + 1) rest
        (if selected then
          SEAAtkinIntegerCompose.integerCompose p modulusLow
            (sourceTower p modulusLow bit) accumulator
         else accumulator)

def SourceActsAs (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (cells : List Int) (iterations : Nat) : Prop :=
  ∀ root : K, aeval root fiber = 0 →
    aeval root (fromCoefficients (castCoefficients p cells)) =
      root ^ (Nat.card (ZMod p)) ^ iterations

theorem source_compose_acts_as (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow left right : List Int)
    (fiberDenotation :
      fromCoefficients (castCoefficients p (modulusLow ++ [1])) = fiber)
    (leftSteps rightSteps : Nat)
    (leftActs : SourceActsAs p K fiber left leftSteps)
    (rightActs : SourceActsAs p K fiber right rightSteps) :
    SourceActsAs p K fiber
      (SEAAtkinIntegerCompose.integerCompose p modulusLow right left)
      (leftSteps + rightSteps) := by
  intro root rootOfFiber
  have rootOfList :
      aeval root (fromCoefficients
        (castCoefficients p (modulusLow ++ [1]))) = 0 := by
    rw [fiberDenotation]
    exact rootOfFiber
  have rightValue := rightActs root rootOfFiber
  have rightRoot := frobenius_power_preserves_fiber_root fiber root
    rootOfFiber rightSteps
  have leftValue := leftActs
    (root ^ (Nat.card (ZMod p)) ^ rightSteps) rightRoot
  rw [SEAAtkinIntegerCompose.integer_compose_at_root p K modulusLow
    right left root rootOfList,
    rightValue, leftValue]
  calc
    (root ^ (Nat.card (ZMod p)) ^ rightSteps) ^
        (Nat.card (ZMod p)) ^ leftSteps =
        root ^ ((Nat.card (ZMod p)) ^ rightSteps *
          (Nat.card (ZMod p)) ^ leftSteps) := by rw [pow_mul]
    _ = root ^ (Nat.card (ZMod p)) ^ (leftSteps + rightSteps) := by
      rw [pow_add, _root_.mul_comm]

theorem source_scan_bits_acts_as (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow : List Int)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = fiber.eraseLead)
    (fiberDenotation :
      fromCoefficients (castCoefficients p (modulusLow ++ [1])) = fiber)
    (bit : Nat) (bits : List Bool) (accumulator : List Int) (steps : Nat)
    (accumulatorActs : SourceActsAs p K fiber accumulator steps) :
    SourceActsAs p K fiber
      (sourceScanBits p modulusLow bit bits accumulator)
      (steps + bitsWeight bit bits) := by
  induction bits generalizing bit accumulator steps with
  | nil => simpa [sourceScanBits, bitsWeight] using accumulatorActs
  | cons selected rest ih =>
      cases selected with
      | false =>
          have next := ih (bit + 1) accumulator steps accumulatorActs
          simpa [sourceScanBits, bitsWeight] using next
      | true =>
          have towerActs :
              SourceActsAs p K fiber (sourceTower p modulusLow bit)
                (2 ^ bit) := by
            intro root rootOfFiber
            exact source_tower_at_root p K fiber modulusLow monic
              lowLength lowDenotation fiberDenotation bit root rootOfFiber
          have updated := source_compose_acts_as p K fiber modulusLow
            accumulator (sourceTower p modulusLow bit) fiberDenotation
            steps (2 ^ bit) accumulatorActs towerActs
          have next := ih (bit + 1)
            (SEAAtkinIntegerCompose.integerCompose p modulusLow
              (sourceTower p modulusLow bit) accumulator)
            (steps + 2 ^ bit) updated
          simpa [sourceScanBits, bitsWeight, Nat.add_assoc] using next

noncomputable def sourcePower (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (iterations : Nat) : List Int :=
  sourceScanBits p modulusLow 0 iterations.bits [0, 1]

theorem source_power_at_root (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow : List Int)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = fiber.eraseLead)
    (fiberDenotation :
      fromCoefficients (castCoefficients p (modulusLow ++ [1])) = fiber)
    (iterations : Nat) (root : K) (rootOfFiber : aeval root fiber = 0) :
    aeval root (fromCoefficients
      (castCoefficients p (sourcePower p modulusLow iterations))) =
        root ^ (Nat.card (ZMod p)) ^ iterations := by
  have initial : SourceActsAs p K fiber [0, 1] 0 := by
    intro a _
    simp [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  have selected := source_scan_bits_acts_as p K fiber modulusLow monic
    lowLength lowDenotation fiberDenotation 0 iterations.bits [0, 1]
    0 initial
  simpa [sourcePower, bits_weight_of_nat] using selected root rootOfFiber

private theorem aeval_ne_both_zero_of_unit_gcd (p : Nat)
    [Fact (Nat.Prime p)] (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber target : (ZMod p)[X]) (root : K)
    (unit : IsUnit (EuclideanDomain.gcd fiber target))
    (fiberZero : aeval root fiber = 0) :
    aeval root target ≠ 0 := by
  intro targetZero
  have gcdZero : aeval root (EuclideanDomain.gcd fiber target) = 0 := by
    rw [EuclideanDomain.gcd_eq_gcd_ab]
    simp [fiberZero, targetZero]
  exact (unit.map (aeval root).toRingHom).ne_zero gcdZero

theorem checked_source_root_has_exact_frobenius_orbit
    (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow : List Int)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = fiber.eraseLead)
    (fiberDenotation :
      fromCoefficients (castCoefficients p (modulusLow ++ [1])) = fiber)
    (root : K) (rootOfFiber : aeval root fiber = 0)
    (r : Nat) (observed : sourcePower p modulusLow r = [0, 1])
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ r →
      IsUnit (EuclideanDomain.gcd fiber
        (fromCoefficients (castCoefficients p
          (sourcePower p modulusLow (r / q))) - X))) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p)) root = r := by
  let frobenius : K → K := fun x => x ^ Nat.card (ZMod p)
  have fixed : Function.IsPeriodicPt frobenius r root := by
    apply (SEAAtkinFiberOrbit.frobenius_period_iff_power root r).2
    have evaluated := source_power_at_root p K fiber modulusLow monic
      lowLength lowDenotation fiberDenotation r root rootOfFiber
    rw [observed] at evaluated
    simpa [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty] using evaluated.symm
  apply SEAAtkinFactorDegree.divisor_eq_of_prime_quotient_exclusion
    (Function.minimalPeriod frobenius root) r fixed.minimalPeriod_dvd
  intro q prime divides shorter
  have smallerFixed : Function.IsPeriodicPt frobenius (r / q) root :=
    Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr shorter
  have smallerPower :=
    (SEAAtkinFiberOrbit.frobenius_period_iff_power root (r / q)).1
      smallerFixed
  have evaluated := source_power_at_root p K fiber modulusLow monic
    lowLength lowDenotation fiberDenotation (r / q) root rootOfFiber
  have targetZero :
      aeval root (fromCoefficients (castCoefficients p
        (sourcePower p modulusLow (r / q))) - X) = 0 := by
    simp only [map_sub, aeval_X]
    rw [evaluated, smallerPower, sub_self]
  exact (aeval_ne_both_zero_of_unit_gcd p K fiber
    (fromCoefficients (castCoefficients p
      (sourcePower p modulusLow (r / q))) - X)
    root (proper q prime divides) rootOfFiber) targetZero

end Cryptopals.SEAAtkinSourceCache
