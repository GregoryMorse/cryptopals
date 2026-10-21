import SEAAtkinMutableCache
import SEAAtkinSourceAgreement
import SEAAtkinFastInitialPower

set_option autoImplicit false

/-! The Python Atkin composition uses two cached reductions per Horner
cell. Under the already-proved Newton reciprocal invariant, replacing
every manual composition in the mutable Frobenius cache with that fast
route leaves the exact integer arrays unchanged, including across calls. -/
namespace Cryptopals.SEAAtkinFastCacheAgreement

open SEAAtkinMutableCache SEAAtkinSourceAgreement
open SEAAtkinSourceCache
open SEAAtkinFastInitialPower
open SEAAtkinIntegerCompose SEAAtkinFastReduction
open Polynomial SchoofTorsionRing SchoofIntBridge

noncomputable def fastGrowCache (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (powers : List (List Int)) :
    List (List Int) :=
  powers ++ [fastComposeDouble p modulusLow.length
    (modulusLow ++ [1]) reciprocal powers.getLast! powers.getLast!]

noncomputable def fastCacheStep (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (bit : Nat)
    (powers : List (List Int)) (selected : Bool)
    (accumulator : List Int) : List (List Int) × List Int :=
  let nextPowers :=
    if bit = powers.length then fastGrowCache p modulusLow reciprocal powers
    else powers
  (nextPowers,
    if selected then fastComposeDouble p modulusLow.length
      (modulusLow ++ [1]) reciprocal nextPowers[bit]! accumulator
    else accumulator)

theorem fast_grow_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (powers : List (List Int))
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastGrowCache p modulusLow reciprocal powers =
      growCache p modulusLow powers := by
  simp only [fastGrowCache, growCache]
  rw [(integer_equals_fast_double p modulusLow reciprocal
    powers.getLast! powers.getLast! cacheNonempty cacheCorrect).symm]

theorem fast_step_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (powers : List (List Int))
    (bit : Nat) (selected : Bool) (accumulator : List Int)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastCacheStep p modulusLow reciprocal bit powers selected accumulator =
      cacheStep p modulusLow bit powers selected accumulator := by
  have composeEq : ∀ value coefficients : List Int,
      fastComposeDouble p modulusLow.length (modulusLow ++ [1])
        reciprocal value coefficients =
      integerCompose p modulusLow value coefficients := by
    intro value coefficients
    exact (integer_equals_fast_double p modulusLow reciprocal
      value coefficients cacheNonempty cacheCorrect).symm
  simp [fastCacheStep, cacheStep,
    fast_grow_eq_source p modulusLow reciprocal powers
      cacheNonempty cacheCorrect, composeEq]

noncomputable def fastScanBits (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (bit : Nat) :
    List Bool → List (List Int) → List Int → List (List Int) × List Int
  | [], powers, accumulator => (powers, accumulator)
  | selected :: rest, powers, accumulator =>
      let next := fastCacheStep p modulusLow reciprocal bit
        powers selected accumulator
      fastScanBits p modulusLow reciprocal (bit + 1) rest next.1 next.2

theorem fast_scan_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (bit : Nat)
    (bits : List Bool) (powers : List (List Int))
    (accumulator : List Int)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastScanBits p modulusLow reciprocal bit bits powers accumulator =
      hostScanBits p modulusLow bit bits powers accumulator := by
  induction bits generalizing bit powers accumulator with
  | nil => rfl
  | cons selected rest ih =>
      simp only [fastScanBits, hostScanBits]
      rw [fast_step_eq_source p modulusLow reciprocal powers bit
        selected accumulator cacheNonempty cacheCorrect]
      exact ih (bit + 1) _ _

noncomputable def fastCalls (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) :
    List Nat → List (List Int) → List (List Int) × List (List Int)
  | [], powers => (powers, [])
  | iterations :: rest, powers =>
      let current := fastScanBits p modulusLow reciprocal 0
        iterations.bits powers [0, 1]
      let later := fastCalls p modulusLow reciprocal rest current.1
      (later.1, current.2 :: later.2)

theorem fast_calls_eq_source (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (iterations : List Nat)
    (powers : List (List Int))
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastCalls p modulusLow reciprocal iterations powers =
      hostCalls p modulusLow iterations powers := by
  induction iterations generalizing powers with
  | nil => rfl
  | cons current rest ih =>
      simp only [fastCalls, hostCalls]
      rw [fast_scan_eq_source p modulusLow reciprocal 0 current.bits
        powers [0, 1] cacheNonempty cacheCorrect]
      rw [ih]

theorem fast_calls_reuse_prefix (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (iterations : List Nat)
    (count : Nat) (nonempty : 0 < count)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    ∃ finalCount : Nat, count ≤ finalCount ∧
      fastCalls p modulusLow reciprocal iterations
        (towerPrefix p modulusLow count) =
        (towerPrefix p modulusLow finalCount,
          iterations.map (sourcePower p modulusLow)) := by
  rw [fast_calls_eq_source p modulusLow reciprocal iterations
    (towerPrefix p modulusLow count) cacheNonempty cacheCorrect]
  exact host_calls_reuse_prefix p modulusLow iterations count nonempty

noncomputable def fastPower (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (iterations : Nat) : List Int :=
  (fastScanBits p modulusLow reciprocal 0 iterations.bits
    [fastPowerX p modulusLow reciprocal p] [0, 1]).2

theorem fast_power_eq_source_power (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (iterations : Nat)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    fastPower p modulusLow reciprocal iterations =
      sourcePower p modulusLow iterations := by
  rw [fastPower, fast_power_x_eq_source p modulusLow reciprocal p
    cacheNonempty cacheCorrect]
  change (fastScanBits p modulusLow reciprocal 0 iterations.bits
    [sourceTower p modulusLow 0] [0, 1]).2 =
      sourcePower p modulusLow iterations
  rw [fast_scan_eq_source p modulusLow reciprocal 0
    iterations.bits [sourceTower p modulusLow 0] [0, 1]
    cacheNonempty cacheCorrect]
  exact host_power_eq_source_power p modulusLow iterations

theorem fast_calls_from_power_seed (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow reciprocal : List Int) (iterations : List Nat)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal)) :
    ∃ finalCount : Nat, 1 ≤ finalCount ∧
      fastCalls p modulusLow reciprocal iterations
        [fastPowerX p modulusLow reciprocal p] =
        (towerPrefix p modulusLow finalCount,
          iterations.map (sourcePower p modulusLow)) := by
  have seed : [fastPowerX p modulusLow reciprocal p] =
      towerPrefix p modulusLow 1 := by
    rw [fast_power_x_eq_source p modulusLow reciprocal p
      cacheNonempty cacheCorrect]
    simp [towerPrefix, sourceTower]
  rw [seed]
  exact fast_calls_reuse_prefix p modulusLow reciprocal
    iterations 1 (by decide) cacheNonempty cacheCorrect

theorem fast_calls_initial_cache (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow : List Int) (iterations : List Nat) :
    ∃ finalCount : Nat, 1 ≤ finalCount ∧
      fastCalls p modulusLow [1] iterations
        [fastPowerX p modulusLow [1] p] =
        (towerPrefix p modulusLow finalCount,
          iterations.map (sourcePower p modulusLow)) := by
  let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  have monic : fiber.Monic :=
    (SEAAtkinFiberInput.appended_unit_fiber p modulusLow).1
  exact fast_calls_from_power_seed p modulusLow [1] iterations
    (by decide) (singleton_cache_correct p fiber monic)

theorem fast_power_initial_cache_eq_source (p : Nat)
    [Fact (Nat.Prime p)] (modulusLow : List Int) (iterations : Nat) :
    fastPower p modulusLow [1] iterations =
      sourcePower p modulusLow iterations := by
  let fiber := fromCoefficients (castCoefficients p (modulusLow ++ [1]))
  have monic : fiber.Monic :=
    (SEAAtkinFiberInput.appended_unit_fiber p modulusLow).1
  exact fast_power_eq_source_power p modulusLow [1] iterations
    (by decide) (singleton_cache_correct p fiber monic)

end Cryptopals.SEAAtkinFastCacheAgreement
