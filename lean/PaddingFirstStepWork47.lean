import PaddingAdaptiveCanonical47
import PaddingOracleConcrete47
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingFirstStepWork47

open PaddingIntervals PaddingRefinementWork47 PaddingQuotientWidth47
open PaddingWindowWork47 PaddingAdaptiveRefine47
open PaddingOracleSourceTrace PaddingSourceController

/-- On the initial interval, a nonnegative multiplier can cause at most one
    quotient position per multiplier unit, even before empty proposals are
    filtered. The bound uses only the modulus/width geometry. -/
theorem initial_quotient_count_le_multiplier_succ (b modulus multiplier : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier) :
    quotientCount (2 * b, 3 * b - 1) multiplier modulus b ≤
      multiplier.toNat + 1 := by
  have positiveModulus : 0 < modulus := by omega
  let first := max 0
    (ceilDiv (2 * b * multiplier - (3 * b - 1)) modulus)
  let last := ((3 * b - 1) * multiplier - 2 * b) / modulus
  have ceiling := (ceiling_division
    (2 * b * multiplier - (3 * b - 1)) modulus
    (ceilDiv (2 * b * multiplier - (3 * b - 1)) modulus)
    positiveModulus).mp (by omega :
      ceilDiv (2 * b * multiplier - (3 * b - 1)) modulus ≤
        ceilDiv (2 * b * multiplier - (3 * b - 1)) modulus)
  have ceilingBelow :
      2 * b * multiplier - (3 * b - 1) ≤ first * modulus := by
    have firstAbove :
        ceilDiv (2 * b * multiplier - (3 * b - 1)) modulus ≤ first := by
      dsimp [first]
      omega
    have scaled := Int.mul_le_mul_of_nonneg_right firstAbove
      (by omega : 0 ≤ modulus)
    omega
  have widthLe : b - 1 ≤ modulus := by omega
  have widthScaled := Int.mul_le_mul_of_nonneg_right widthLe
    nonnegativeMultiplier
  have numeratorIdentity :
      (3 * b - 1) * multiplier - 2 * b =
        (2 * b * multiplier - (3 * b - 1)) +
          (b - 1) * multiplier + (b - 1) := by ring
  have numeratorBelow :
      (3 * b - 1) * multiplier - 2 * b <
        (first + multiplier + 1) * modulus := by
    rw [numeratorIdentity]
    have tail : b - 1 < modulus := by omega
    have expanded : (first + multiplier + 1) * modulus =
        first * modulus + modulus * multiplier + modulus := by ring
    rw [expanded]
    omega
  have lastBound : last ≤ first + multiplier := by
    by_contra opposite
    have lower : first + multiplier + 1 ≤ last := by omega
    have scaled := (Int.le_ediv_iff_mul_le positiveModulus).mp lower
    omega
  change (last - first + 1).toNat ≤ multiplier.toNat + 1
  omega

theorem initial_adaptive_canonical_count_le_multiplier_succ
    (b modulus multiplier : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (nonnegativeMultiplier : 0 ≤ multiplier) :
    adaptiveProposalCount [(2 * b, 3 * b - 1)]
      (multiplier % modulus) modulus b ≤ multiplier.toNat + 1 := by
  have positiveModulus : 0 < modulus := by omega
  have nonnegativeResidue := Int.emod_nonneg multiplier
    (by omega : modulus ≠ 0)
  have residueLe : multiplier % modulus ≤ multiplier := by
    by_cases small : multiplier < modulus
    · rw [Int.emod_eq_of_lt nonnegativeMultiplier small]
    · have bound := Int.emod_lt_of_pos multiplier positiveModulus
      omega
  have raw := initial_quotient_count_le_multiplier_succ b modulus
    (multiplier % modulus) positiveB threeB nonnegativeResidue
  have count : adaptiveProposalCount [(2 * b, 3 * b - 1)]
      (multiplier % modulus) modulus b ≤
      (multiplier % modulus).toNat + 1 := by
    exact Nat.le_trans (Nat.min_le_left _ _) (by
      simpa only [proposalCount, Nat.add_zero] using raw)
  omega

/-- A successful initial linear search cannot return a multiplier beyond
    its finite query window. -/
theorem linear_hit_within_fuel (oracle : Int → Bool) (first : Int)
    (fuel : Nat) (hit : Int)
    (found : (linear oracle first fuel).answer = some hit) :
    first ≤ hit ∧ hit < first + (fuel : Int) := by
  have detail := PaddingSourceScan.found_properties oracle first
    (first + (fuel : Int) - 1) hit fuel (by
      change (PaddingSourceScan.scan oracle first
        (first + (fuel : Int) - 1) fuel).answer = some hit at found
      exact found)
  exact ⟨detail.1, by omega⟩

/-- On the first actual controller branch, the quotient work of the selected
    multiplier is bounded by the finite query window, without any assumption
    about the oracle's answer distribution. -/
theorem initial_choose_count_bounded (oracle : Int → Bool)
    (modulus b : Int) (fuel : Nat) (hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (found : (choose oracle modulus b (initialState b 0) fuel).answer =
      some hit) :
    let limit := (ceilDiv modulus (3 * b) + (fuel : Int)).toNat
    proposalCount [(2 * b, 3 * b - 1)] hit modulus b ≤ limit ∧
      adaptiveProposalCount [(2 * b, 3 * b - 1)]
        (hit % modulus) modulus b ≤ limit := by
  let first := ceilDiv modulus (3 * b)
  have firstNonnegative : 0 ≤ first :=
    ceil_nonnegative modulus (3 * b) (by omega) (by omega)
  have linearFound : (linear oracle first fuel).answer = some hit := by
    simpa only [first, choose, initialState] using found
  have bounds := linear_hit_within_fuel oracle first fuel hit linearFound
  have hitNonnegative : 0 ≤ hit := by omega
  have raw := initial_quotient_count_le_multiplier_succ b modulus hit
    positiveB threeB hitNonnegative
  have signed := initial_adaptive_canonical_count_le_multiplier_succ
    b modulus hit positiveB threeB hitNonnegative
  have limitBound : hit.toNat + 1 ≤
      (first + (fuel : Int)).toNat := by omega
  refine ⟨?_, Nat.le_trans signed limitBound⟩
  simpa only [proposalCount, Nat.add_zero] using
    (Nat.le_trans raw limitBound)

theorem initial_choose_refinement_work_bounded (oracle : Int → Bool)
    (modulus b : Int) (fuel : Nat) (hit : Int)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (found : (choose oracle modulus b (initialState b 0) fuel).answer =
      some hit) :
    let limit := (ceilDiv modulus (3 * b) + (fuel : Int)).toNat
    (PaddingOracleHostMerge.refine [(2 * b, 3 * b - 1)] hit modulus b).length ≤
      limit ∧
    (sortMeasured (PaddingOracleHostRefine.rawRefine
      [(2 * b, 3 * b - 1)] hit modulus b)).2 ≤ limit * limit ∧
    (PaddingAdaptiveCanonical47.adaptiveCanonicalRefine
      [(2 * b, 3 * b - 1)] hit modulus b).length ≤ limit ∧
    adaptiveSortComparisons [(2 * b, 3 * b - 1)]
      (hit % modulus) modulus b ≤ limit * limit := by
  have counts := initial_choose_count_bounded oracle modulus b fuel hit
    positiveB threeB found
  let limit := (ceilDiv modulus (3 * b) + (fuel : Int)).toNat
  have rawLength := refine_length_le [(2 * b, 3 * b - 1)] hit modulus b
  have rawSort := refine_sort_comparisons_le
    [(2 * b, 3 * b - 1)] hit modulus b
  have adaptiveLength := adaptiveRefine_length_le
    [(2 * b, 3 * b - 1)] (hit % modulus) modulus b
  have adaptiveSort := adaptiveSort_comparisons_le
    [(2 * b, 3 * b - 1)] (hit % modulus) modulus b
  have rawSquare := Nat.mul_le_mul counts.1 counts.1
  have adaptiveSquare := Nat.mul_le_mul counts.2 counts.2
  exact ⟨Nat.le_trans rawLength counts.1,
    Nat.le_trans rawSort rawSquare,
    Nat.le_trans adaptiveLength counts.2,
    Nat.le_trans adaptiveSort adaptiveSquare⟩

theorem fixture_initial_start :
    ceilDiv (Cryptopals.SimplePaddingOracle.fixtureN : Int)
      (3 * (Cryptopals.SimplePaddingOracle.fixtureB : Int)) = 14235 := by
  decide +kernel

theorem fixture_initial_refinement_work_bounded
    (oracle : Int → Bool) (fuel : Nat) (hit : Int)
    (found : (choose oracle
      (Cryptopals.SimplePaddingOracle.fixtureN : Int)
      (Cryptopals.SimplePaddingOracle.fixtureB : Int)
      (initialState (Cryptopals.SimplePaddingOracle.fixtureB : Int) 0)
      fuel).answer = some hit) :
    let b := (Cryptopals.SimplePaddingOracle.fixtureB : Int)
    let n := (Cryptopals.SimplePaddingOracle.fixtureN : Int)
    let limit := (14235 + (fuel : Int)).toNat
    (PaddingOracleHostMerge.refine [(2 * b, 3 * b - 1)] hit n b).length ≤
      limit ∧
    (sortMeasured (PaddingOracleHostRefine.rawRefine
      [(2 * b, 3 * b - 1)] hit n b)).2 ≤ limit * limit ∧
    (PaddingAdaptiveCanonical47.adaptiveCanonicalRefine
      [(2 * b, 3 * b - 1)] hit n b).length ≤ limit ∧
    adaptiveSortComparisons [(2 * b, 3 * b - 1)]
      (hit % n) n b ≤ limit * limit := by
  have positiveB : 0 < (Cryptopals.SimplePaddingOracle.fixtureB : Int) := by
    decide +kernel
  have threeB :
      3 * (Cryptopals.SimplePaddingOracle.fixtureB : Int) ≤
        (Cryptopals.SimplePaddingOracle.fixtureN : Int) := by
    decide +kernel
  have general := initial_choose_refinement_work_bounded oracle
    (Cryptopals.SimplePaddingOracle.fixtureN : Int)
    (Cryptopals.SimplePaddingOracle.fixtureB : Int) fuel hit
    positiveB threeB found
  simpa only [fixture_initial_start] using general

end Cryptopals.PaddingFirstStepWork47
