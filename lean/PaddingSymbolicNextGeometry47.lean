import PaddingSecondHit47

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicNextGeometry47

open PaddingIntervals PaddingSourceSeek

def currentMultiplier (j : Int) : Int := 1 + 128 * j
def nextIndex (j : Int) : Int := 2 * j + 1
def nextMultiplier (j : Int) : Int := currentMultiplier (nextIndex j)
def currentWidth (b j : Int) : Int := (b - 1) / currentMultiplier j

theorem next_multiplier_eq (j : Int) :
    nextMultiplier j = 2 * currentMultiplier j + 127 := by
  simp [nextMultiplier, nextIndex, currentMultiplier]
  ring

theorem next_multiplier_positive (j : Int) (positiveJ : 1 ≤ j) :
    0 < nextMultiplier j := by
  dsimp [nextMultiplier, nextIndex, currentMultiplier]
  omega

theorem width_division_bounds (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    1 ≤ currentWidth b j ∧
    currentWidth b j * currentMultiplier j ≤ b - 1 ∧
    b - 1 < (currentWidth b j + 1) * currentMultiplier j := by
  have currentPositive : 0 < currentMultiplier j := by
    dsimp [currentMultiplier]
    omega
  have currentBelow : currentMultiplier j ≤ b - 1 := by
    rw [next_multiplier_eq] at nextSmall
    omega
  have widthPositive : 1 ≤ currentWidth b j := by
    change 1 ≤ (b - 1) / currentMultiplier j
    exact (Int.le_ediv_iff_mul_le currentPositive).mpr (by omega)
  have division : (b - 1) / currentMultiplier j = currentWidth b j := rfl
  rw [Int.ediv_eq_iff_of_pos currentPositive] at division
  exact ⟨widthPositive, division.1,
    by simpa only [add_mul, one_mul] using division.2⟩

theorem next_width_no_wrap (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    currentWidth b j * nextMultiplier j < 254 * b := by
  obtain ⟨widthPositive, widthBound, _⟩ :=
    width_division_bounds b j positiveJ nextSmall
  have currentLarge : 127 ≤ currentMultiplier j := by
    dsimp [currentMultiplier]
    omega
  have extra : 0 ≤ currentWidth b j * (currentMultiplier j - 127) :=
    Int.mul_nonneg (by omega) (by omega)
  rw [next_multiplier_eq]
  nlinarith

theorem next_width_halves (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    2 * ((b - 1) / nextMultiplier j) ≤ currentWidth b j := by
  obtain ⟨widthPositive, _, widthUpper⟩ :=
    width_division_bounds b j positiveJ nextSmall
  have currentPositive : 0 < currentMultiplier j := by
    dsimp [currentMultiplier]
    omega
  have nextPositive : 0 < nextMultiplier j := by
    rw [next_multiplier_eq]
    omega
  let nextWidth := (b - 1) / nextMultiplier j
  have nextBound : nextWidth * nextMultiplier j ≤ b - 1 :=
    (Int.le_ediv_iff_mul_le nextPositive).mp (le_refl nextWidth)
  have nextNonnegative : 0 ≤ nextWidth :=
    Int.ediv_nonneg (by omega) (by omega)
  by_contra contrary
  have gap : 0 ≤ (2 * nextWidth - currentWidth b j - 1) *
      currentMultiplier j :=
    Int.mul_nonneg (by omega) (by omega)
  rw [next_multiplier_eq] at nextBound
  nlinarith

theorem next_start_quotient (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    ceilDiv
      (2 * ((2 * b + currentWidth b j) * currentMultiplier j - 2 * b))
      (256 * b) = nextIndex j := by
  obtain ⟨widthPositive, widthBound, _⟩ :=
    width_division_bounds b j positiveJ nextSmall
  have bPositive : 0 < b :=
    lt_trans (next_multiplier_positive j positiveJ) nextSmall
  have positiveModulus : 0 < 256 * b := by omega
  have numerator :
      2 * ((2 * b + currentWidth b j) * currentMultiplier j - 2 * b) =
        (2 * j) * (256 * b) +
          2 * currentWidth b j * currentMultiplier j := by
    dsimp [currentMultiplier]
    ring
  have atMost : ceilDiv
      (2 * ((2 * b + currentWidth b j) * currentMultiplier j - 2 * b))
        (256 * b) ≤ nextIndex j :=
    (ceiling_division _ _ (nextIndex j) positiveModulus).mpr (by
      rw [numerator]
      dsimp [nextIndex]
      nlinarith)
  have abovePrevious : ¬ ceilDiv
      (2 * ((2 * b + currentWidth b j) * currentMultiplier j - 2 * b))
        (256 * b) ≤ nextIndex j - 1 := by
    intro bound
    have impossible := (ceiling_division _ _ (nextIndex j - 1)
      positiveModulus).mp bound
    rw [numerator] at impossible
    dsimp [nextIndex] at impossible
    have productPositive : 0 < currentWidth b j * currentMultiplier j :=
      Int.mul_pos (by omega) (by dsimp [currentMultiplier]; omega)
    nlinarith
  omega

theorem next_window_geometry (b j : Int) (positiveJ : 1 ≤ j)
    (nextSmall : nextMultiplier j < b) :
    nextMultiplier j - 1 ≤
      (window (2 * b, 2 * b + currentWidth b j) (256 * b) b
        (nextIndex j)).first ∧
    (window (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j)).first ≤ nextMultiplier j ∧
    (window (2 * b, 2 * b + currentWidth b j) (256 * b) b
      (nextIndex j)).last = nextMultiplier j := by
  obtain ⟨widthPositive, widthBound, _⟩ :=
    width_division_bounds b j positiveJ nextSmall
  have targetPositive := next_multiplier_positive j positiveJ
  have bPositive : 0 < b := lt_trans targetPositive nextSmall
  have denominatorPositive : 0 < 2 * b + currentWidth b j := by omega
  have numerator : 2 * b + (nextIndex j) * (256 * b) =
      2 * b * nextMultiplier j := by
    simp [nextMultiplier, currentMultiplier]
    ring
  have atMost : (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).first ≤ nextMultiplier j := by
    change ceilDiv (2 * b + nextIndex j * (256 * b))
      (2 * b + currentWidth b j) ≤ nextMultiplier j
    exact (ceiling_division _ _ _ denominatorPositive).mpr (by
      rw [numerator]
      have nonnegativeProduct : 0 ≤
          currentWidth b j * nextMultiplier j :=
        Int.mul_nonneg (by omega) (by omega)
      nlinarith)
  have notEarlier : ¬ (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).first ≤ nextMultiplier j - 2 := by
    intro early
    change ceilDiv (2 * b + nextIndex j * (256 * b))
      (2 * b + currentWidth b j) ≤ nextMultiplier j - 2 at early
    have impossible := (ceiling_division _ _ _ denominatorPositive).mp early
    rw [numerator] at impossible
    have multiplierForm := next_multiplier_eq j
    have currentLarge : 125 ≤ currentMultiplier j := by
      dsimp [currentMultiplier]
      omega
    have extra : 0 ≤ currentWidth b j * (currentMultiplier j - 125) :=
      Int.mul_nonneg (by omega) (by omega)
    nlinarith
  have last : (window (2 * b, 2 * b + currentWidth b j)
      (256 * b) b (nextIndex j)).last = nextMultiplier j := by
    change (3 * b - 1 + nextIndex j * (256 * b)) / (2 * b) =
      nextMultiplier j
    rw [Int.ediv_eq_iff_of_pos (by omega : 0 < 2 * b)]
    have numeratorLast : 3 * b - 1 + nextIndex j * (256 * b) =
        2 * b * nextMultiplier j + (b - 1) := by
      simp [nextIndex, nextMultiplier, currentMultiplier]
      ring
    rw [numeratorLast]
    constructor <;> nlinarith
  exact ⟨by omega, atMost, last⟩

end Cryptopals.PaddingSymbolicNextGeometry47
