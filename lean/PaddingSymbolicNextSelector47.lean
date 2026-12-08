import PaddingSymbolicNextGeometry47

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicNextSelector47

open PaddingIntervals PaddingSourceScan PaddingSourceSeek
open PaddingSourceSingle PaddingSourceController PaddingOracleSourceTrace
open PaddingLinearSelectorFamily47 PaddingLinearPrefixRecurrence47
open PaddingSymbolicNextGeometry47

theorem before_target_rejected (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    honestOracle b (nextMultiplier j - 1) = false := by
  have targetPositive := next_multiplier_positive j positiveJ
  have positiveB : 0 < b := lt_trans targetPositive nextSmall
  have product : (2 * b + 1) * (nextMultiplier j - 1) =
      (nextMultiplier j - 1) + (256 * b) * nextIndex j := by
    simp [nextMultiplier, nextIndex, currentMultiplier]
    ring
  have residue : ((2 * b + 1) * (nextMultiplier j - 1)) %
      (256 * b) = nextMultiplier j - 1 := by
    rw [product, Int.add_mul_emod_self_left]
    exact Int.emod_eq_of_lt (by omega) (by omega)
  unfold honestOracle
  rw [residue]
  simp [show ¬ 2 * b ≤ nextMultiplier j - 1 by omega]

theorem target_accepted (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    honestOracle b (nextMultiplier j) = true := by
  have targetPositive := next_multiplier_positive j positiveJ
  have positiveB : 0 < b := lt_trans targetPositive nextSmall
  have product : (2 * b + 1) * nextMultiplier j =
      (2 * b + nextMultiplier j) + (256 * b) * nextIndex j := by
    simp [nextMultiplier, nextIndex, currentMultiplier]
    ring
  have residue : ((2 * b + 1) * nextMultiplier j) %
      (256 * b) = 2 * b + nextMultiplier j := by
    rw [product, Int.add_mul_emod_self_left]
    exact Int.emod_eq_of_lt (by omega) (by omega)
  unfold honestOracle
  rw [residue]
  simp [show 2 * b ≤ 2 * b + nextMultiplier j by omega,
    show 2 * b + nextMultiplier j < 3 * b by omega]

theorem next_seek (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    (seek (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j) (3 * b).toNat).answer = some (nextIndex j) ∧
    (seek (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j) (3 * b).toNat).skipped = [] ∧
    (seek (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j) (3 * b).toNat).windows = 1 := by
  have geometry := next_window_geometry b j positiveJ nextSmall
  have valid : (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).first ≤
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).last := by omega
  have positiveB : 0 < b :=
    lt_trans (next_multiplier_positive j positiveJ) nextSmall
  cases count : (3 * b).toNat with
  | zero => omega
  | succ remainder => simp [seek, valid]

theorem next_scan (b j : Int) (fuel : Nat)
    (positiveJ : 1 ≤ j) (nextSmall : nextMultiplier j < b)
    (enough : 2 ≤ fuel) :
    (scan (honestOracle b)
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).first
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).last fuel).answer =
          some (nextMultiplier j) ∧
    1 ≤ (scan (honestOracle b)
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).first
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).last fuel).calls ∧
    (scan (honestOracle b)
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).first
      (window (2 * b, 2 * b + currentWidth b j)
        (256 * b) b (nextIndex j)).last fuel).calls ≤ 2 := by
  let first := (window (2 * b, 2 * b + currentWidth b j)
    (256 * b) b (nextIndex j)).first
  have geometry := next_window_geometry b j positiveJ nextSmall
  have last : (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).last = nextMultiplier j := geometry.2.2
  have firstEither : first = nextMultiplier j - 1 ∨
      first = nextMultiplier j := by
    dsimp [first]
    omega
  have fuelEq : fuel = (fuel - 2) + 2 := by omega
  rcases firstEither with prior | atTarget
  · change (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).first = nextMultiplier j - 1 at prior
    rw [last, prior, fuelEq]
    simp [scan, before_target_rejected b j positiveJ nextSmall,
      target_accepted b j positiveJ nextSmall,
      show ¬ nextMultiplier j < nextMultiplier j - 1 by omega]
  · change (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).first = nextMultiplier j at atTarget
    rw [last, atTarget, fuelEq]
    simp [scan, target_accepted b j positiveJ nextSmall]

theorem next_search (b j : Int) (fuel : Nat)
    (positiveJ : 1 ≤ j) (nextSmall : nextMultiplier j < b)
    (enough : 2 ≤ fuel) :
    (PaddingSourceSingle.search (honestOracle b)
      (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j) fuel).answer = some (nextMultiplier j) ∧
    1 ≤ (PaddingSourceSingle.search (honestOracle b)
      (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j) fuel).calls ∧
    (PaddingSourceSingle.search (honestOracle b)
      (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j) fuel).calls ≤ 2 := by
  cases fuel with
  | zero => omega
  | succ budget =>
      have located := (next_seek b j positiveJ nextSmall).1
      have scanned := next_scan b j (budget + 1) positiveJ nextSmall
        (by omega)
      rw [PaddingSourceSingle.search]
      dsimp only
      rw [located]
      dsimp only
      rw [scanned.1]
      exact ⟨rfl, scanned.2.1, scanned.2.2⟩

theorem next_choose (b j : Int) (state : State) (fuel : Nat)
    (positiveJ : 1 ≤ j) (nextSmall : nextMultiplier j < b)
    (enough : 2 ≤ fuel)
    (previous : state.previous = some (currentMultiplier j))
    (intervals : state.intervals =
      [(2 * b, 2 * b + currentWidth b j)]) :
    (choose (honestOracle b) (256 * b) b state fuel).answer =
        some (nextMultiplier j) ∧
    1 ≤ (choose (honestOracle b) (256 * b) b state fuel).calls ∧
    (choose (honestOracle b) (256 * b) b state fuel).calls ≤ 2 := by
  have quotient := next_start_quotient b j positiveJ nextSmall
  simpa only [choose, previous, intervals, quotient] using
    next_search b j fuel positiveJ nextSmall enough

theorem next_refine_exact_list (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    PaddingOracleHostMerge.refine
      [(2 * b, 2 * b + currentWidth b j)]
      (nextMultiplier j) (256 * b) b =
        [(2 * b, 2 * b + (b - 1) / nextMultiplier j)] := by
  have widthPositive := (width_division_bounds b j positiveJ nextSmall).1
  have narrow := next_width_no_wrap b j positiveJ nextSmall
  have targetPositive := next_multiplier_positive j positiveJ
  have indexNonnegative : 0 ≤ nextIndex j := by
    dsimp [nextIndex]
    omega
  have refined := anchored_refine_exact_list b (currentWidth b j)
    (nextIndex j) (nextMultiplier j) (by omega) (by omega)
    indexNonnegative targetPositive rfl narrow
  have halved := next_width_halves b j positiveJ nextSmall
  have widthNonnegative : 0 ≤ (b - 1) / nextMultiplier j :=
    Int.ediv_nonneg (by omega) (by omega)
  have smaller : (b - 1) / nextMultiplier j ≤ currentWidth b j := by
    omega
  simpa only [min_eq_right smaller] using refined

theorem symbolic_next_choice (b j : Int) (state : State) (fuel : Nat)
    (positiveJ : 1 ≤ j) (nextSmall : nextMultiplier j < b)
    (enough : 2 ≤ fuel)
    (previous : state.previous = some (currentMultiplier j))
    (intervals : state.intervals =
      [(2 * b, 2 * b + currentWidth b j)]) :
    (choose (honestOracle b) (256 * b) b state fuel).answer =
        some (nextMultiplier j) ∧
    1 ≤ (choose (honestOracle b) (256 * b) b state fuel).calls ∧
    (choose (honestOracle b) (256 * b) b state fuel).calls ≤ 2 ∧
    PaddingOracleHostMerge.refine state.intervals
      (nextMultiplier j) (256 * b) b =
        [(2 * b, 2 * b + currentWidth b (nextIndex j))] ∧
    2 * currentWidth b (nextIndex j) ≤ currentWidth b j := by
  have selected := next_choose b j state fuel positiveJ nextSmall enough
    previous intervals
  have refined := next_refine_exact_list b j positiveJ nextSmall
  have halved := next_width_halves b j positiveJ nextSmall
  refine ⟨selected.1, selected.2.1, selected.2.2, ?_, ?_⟩
  · rw [intervals]
    simpa only [currentWidth, nextMultiplier] using refined
  · simpa only [currentWidth, nextMultiplier] using halved

end Cryptopals.PaddingSymbolicNextSelector47
