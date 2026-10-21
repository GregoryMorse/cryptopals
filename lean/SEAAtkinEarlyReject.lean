import SEAAtkinSourceCache
import SEAAtkinGcdCheck
import SEAAtkinFactorDegree
import SEAAtkinFiberInput
import SEAAtkinFastCacheAgreement

import Mathlib.Tactic

set_option autoImplicit false

/-! A failed proper-suborder gcd in the Atkin source array loop is a
permanent equal-degree obstruction. An irreducible factor in that gcd
has a Frobenius orbit shorter than the current candidate order, so no
later candidate can make every factor have its own degree. -/
namespace Cryptopals.SEAAtkinEarlyReject

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinSourceCache SEAAtkinGcdCheck
open SEAAtkinFastCacheAgreement

theorem failed_array_gcd_excludes_larger_equal_degree
    (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow powerCells : List Int) (n s : Nat)
    (nPositive : 0 < n) (larger : n < s)
    (actsAtRoot : ∀ (K : Type) [Field K] [Algebra (ZMod p) K],
      ∀ root : K,
        aeval root (fromCoefficients
          (castCoefficients p (modulusLow ++ [1]))) = 0 →
        aeval root (fromCoefficients (castCoefficients p powerCells)) =
          root ^ (Nat.card (ZMod p)) ^ n)
    (failed : ¬ IsUnit (EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
      (fromCoefficients (castCoefficients p powerCells) - X)))
    (laterEqualDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  let fiber : (ZMod p)[X] :=
    fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  let target : (ZMod p)[X] :=
    fromCoefficients (castCoefficients p powerCells) - X
  obtain ⟨monic, _, _⟩ :=
    SEAAtkinFiberInput.appended_unit_fiber p modulusLow
  have gcdNonzero : EuclideanDomain.gcd fiber target ≠ 0 := by
    intro zero
    exact monic.ne_zero (EuclideanDomain.gcd_eq_zero_iff.mp zero).1
  obtain ⟨factor, irreducible, dividesGcd⟩ :=
    WfDvdMonoid.exists_irreducible_factor failed gcdNonzero
  have dividesFiber : factor ∣ fiber :=
    dividesGcd.trans (EuclideanDomain.gcd_dvd_left fiber target)
  have dividesTarget : factor ∣ target :=
    dividesGcd.trans (EuclideanDomain.gcd_dvd_right fiber target)
  have : Fact (Irreducible factor) := ⟨irreducible⟩
  have : NeZero factor.natDegree :=
    NeZero.of_pos irreducible.natDegree_pos
  let K := AdjoinRoot factor
  let root : K := AdjoinRoot.root factor
  have rootFiber : aeval root fiber = 0 :=
    (irreducible.dvd_iff_aeval_eq_zero (b := root) (by aesop)).mpr
      dividesFiber
  have rootTarget : aeval root target = 0 :=
    (irreducible.dvd_iff_aeval_eq_zero (b := root) (by aesop)).mpr
      dividesTarget
  have powerAtRoot := actsAtRoot K root rootFiber
  have fixed : root ^ (Nat.card (ZMod p)) ^ n = root := by
    dsimp [target] at rootTarget
    simpa only [map_sub, aeval_X, sub_eq_zero, powerAtRoot] using rootTarget
  have dividesFrobenius :
      factor ∣ X ^ (Nat.card (ZMod p)) ^ n - X := by
    apply (irreducible.dvd_iff_aeval_eq_zero
      (b := root) (by aesop)).mp
    simpa only [map_sub, aeval_X_pow, aeval_X, sub_eq_zero] using fixed
  have degreeDivides : factor.natDegree ∣ n :=
    irreducible.natDegree_dvd_of_dvd_X_pow_card_pow_sub_X
      dividesFrobenius
  have degreeSmall : factor.natDegree ≤ n :=
    Nat.le_of_dvd nPositive degreeDivides
  have degreeLater := laterEqualDegree factor irreducible dividesFiber
  omega

theorem failed_array_length_excludes_larger_equal_degree
    (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow powerCells : List Int) (n s : Nat)
    (nPositive : 0 < n) (larger : n < s)
    (actsAtRoot : ∀ (K : Type) [Field K] [Algebra (ZMod p) K],
      ∀ root : K,
        aeval root (fromCoefficients
          (castCoefficients p (modulusLow ++ [1]))) = 0 →
        aeval root (fromCoefficients (castCoefficients p powerCells)) =
          root ^ (Nat.card (ZMod p)) ^ n)
    (failed :
      (sourceMonicGcd p (modulusLow ++ [1])
        (sourceIntegerAdd p powerCells
          (sourceIntegerNeg p [0, 1]))).length ≠ 1)
    (laterEqualDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  let testCells := sourceIntegerAdd p powerCells
    (sourceIntegerNeg p [0, 1])
  have testDenotation :
      fromCoefficients (castCoefficients p testCells) =
        fromCoefficients (castCoefficients p powerCells) - X := by
    dsimp [testCells]
    rw [sourceIntegerAdd_correct, sourceIntegerNeg_correct]
    simp [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
    ring
  have nonunit : ¬ IsUnit (EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
      (fromCoefficients (castCoefficients p powerCells) - X)) := by
    intro unit
    apply failed
    apply (source_gcd_length_one_iff_coprime p
      (modulusLow ++ [1]) testCells).mpr
    rwa [testDenotation]
  exact failed_array_gcd_excludes_larger_equal_degree p modulusLow
    powerCells n s nPositive larger actsAtRoot nonunit laterEqualDegree

theorem failed_source_gcd_excludes_later_equal_degree
    (p : Nat) [Fact (Nat.Prime p)] (modulusLow : List Int)
    (r s q : Nat) (rPositive : 0 < r)
    (prime : Nat.Prime q) (dividesR : q ∣ r) (later : r ≤ s)
    (failed : ¬ IsUnit (EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
      (fromCoefficients (castCoefficients p
        (sourcePower p modulusLow (r / q))) - X)))
    (laterEqualDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  have quotientPositive : 0 < r / q :=
    Nat.div_pos (Nat.le_of_dvd rPositive dividesR) prime.pos
  have smaller : r / q < s := by
    exact lt_of_lt_of_le
      (Nat.div_lt_self rPositive prime.one_lt) later
  apply failed_array_gcd_excludes_larger_equal_degree p modulusLow
    (sourcePower p modulusLow (r / q)) (r / q) s
    quotientPositive smaller ?_ failed laterEqualDegree
  intro K _ _ root rootFiber
  obtain ⟨monic, degree, lowDenotation⟩ :=
    SEAAtkinFiberInput.appended_unit_fiber p modulusLow
  exact source_power_at_root p K
    (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
    modulusLow monic degree.symm lowDenotation rfl
    (r / q) root rootFiber

theorem failed_source_length_excludes_later_equal_degree
    (p : Nat) [Fact (Nat.Prime p)] (modulusLow : List Int)
    (r s q : Nat) (rPositive : 0 < r)
    (prime : Nat.Prime q) (dividesR : q ∣ r) (later : r ≤ s)
    (failed :
      (sourceMonicGcd p (modulusLow ++ [1])
        (sourceIntegerAdd p
          (sourcePower p modulusLow (r / q))
          (sourceIntegerNeg p [0, 1]))).length ≠ 1)
    (laterEqualDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  let testCells := sourceIntegerAdd p
    (sourcePower p modulusLow (r / q))
    (sourceIntegerNeg p [0, 1])
  have testDenotation :
      fromCoefficients (castCoefficients p testCells) =
        fromCoefficients (castCoefficients p
          (sourcePower p modulusLow (r / q))) - X := by
    dsimp [testCells]
    rw [sourceIntegerAdd_correct, sourceIntegerNeg_correct]
    simp [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
    ring
  have nonunit : ¬ IsUnit (EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
      (fromCoefficients (castCoefficients p
        (sourcePower p modulusLow (r / q))) - X)) := by
    intro unit
    apply failed
    apply (source_gcd_length_one_iff_coprime p
      (modulusLow ++ [1]) testCells).mpr
    rwa [testDenotation]
  exact failed_source_gcd_excludes_later_equal_degree p modulusLow
    r s q rPositive prime dividesR later nonunit laterEqualDegree

theorem failed_initialized_fast_length_excludes_later_equal_degree
    (p : Nat) [Fact (Nat.Prime p)] (modulusLow : List Int)
    (r s q : Nat) (rPositive : 0 < r)
    (prime : Nat.Prime q) (dividesR : q ∣ r) (later : r ≤ s)
    (failed :
      (sourceMonicGcd p (modulusLow ++ [1])
        (sourceIntegerAdd p
          (fastPower p modulusLow [1] (r / q))
          (sourceIntegerNeg p [0, 1]))).length ≠ 1)
    (laterEqualDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  rw [fast_power_initial_cache_eq_source] at failed
  exact failed_source_length_excludes_later_equal_degree p modulusLow
    r s q rPositive prime dividesR later failed laterEqualDegree

/-- The literal pre-scan `powers[0]` is the binary modular-power seed,
not a one-iteration composition. Its root action is exactly Frobenius,
so a failed seed gcd detects a degree-one factor. -/
theorem failed_initial_seed_guard_excludes_equal_degree
    (p : Nat) [Fact (Nat.Prime p)] (modulusLow : List Int)
    (s : Nat) (atLeastTwo : 2 ≤ s)
    (failed :
      (sourceMonicGcd p (modulusLow ++ [1])
        (sourceIntegerAdd p (sourceTower p modulusLow 0)
          (sourceIntegerNeg p [0, 1]))).length ≠ 1)
    (equalDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  apply failed_array_length_excludes_larger_equal_degree p modulusLow
    (sourceTower p modulusLow 0) 1 s (by decide) (by omega)
    ?_ failed equalDegree
  intro K _ _ root rootFiber
  obtain ⟨monic, degree, lowDenotation⟩ :=
    SEAAtkinFiberInput.appended_unit_fiber p modulusLow
  have rootAction := source_tower_at_root p K
    (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
    modulusLow monic degree.symm lowDenotation rfl
    0 root rootFiber
  simpa only [pow_zero, pow_one] using rootAction

theorem failed_initialized_fast_seed_guard_excludes_equal_degree
    (p : Nat) [Fact (Nat.Prime p)] (modulusLow : List Int)
    (s : Nat) (atLeastTwo : 2 ≤ s)
    (failed :
      (sourceMonicGcd p (modulusLow ++ [1])
        (sourceIntegerAdd p
          (SEAAtkinFastInitialPower.fastPowerX p modulusLow [1] p)
          (sourceIntegerNeg p [0, 1]))).length ≠ 1)
    (equalDegree : ∀ factor : (ZMod p)[X],
      Irreducible factor →
      factor ∣ fromCoefficients (castCoefficients p (modulusLow ++ [1])) →
      factor.natDegree = s) : False := by
  rw [SEAAtkinFastInitialPower.fast_power_x_initial_cache] at failed
  exact failed_initial_seed_guard_excludes_equal_degree
    p modulusLow s atLeastTwo failed equalDegree

end Cryptopals.SEAAtkinEarlyReject
