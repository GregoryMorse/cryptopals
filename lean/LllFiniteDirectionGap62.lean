import LllPrimitiveExposure62
import Mathlib.Data.Finset.Pi
import Mathlib.Data.Int.Interval
import Mathlib.Tactic.Linarith

set_option autoImplicit false

/-! Reduce a direction-gap claim to a finite integer-coordinate box.
The finite check remains an explicit premise for any particular source lattice. -/
namespace Cryptopals.LllFiniteDirectionGap62

open LllGramSchmidtUpdates62 (norm)
open LllReductionState62 (rationalize)

def coordinateBox (n radius : Nat) : Finset (Fin n → Int) := by
  classical
  exact ((Finset.univ : Finset (Fin n)).pi
    (fun _ => Finset.Icc (-(radius : Int)) (radius : Int))).image
      (fun values index => values index (Finset.mem_univ index))

theorem mem_coordinateBox_of_bounds {n radius : Nat} (vector : Fin n → Int)
    (bounded : ∀ index, |vector index| ≤ (radius : Int)) :
    vector ∈ coordinateBox n radius := by
  classical
  unfold coordinateBox
  apply Finset.mem_image.mpr
  refine ⟨(fun index (_ : index ∈ (Finset.univ : Finset (Fin n))) => vector index), ?_, ?_⟩
  · apply Finset.mem_pi.mpr
    intro index _
    simpa only [Finset.mem_Icc] using (abs_le.mp (bounded index))
  · funext index
    rfl

theorem coordinate_square_le_norm {n : Nat} (vector : Fin n → Int)
    (index : Fin n) :
    (vector index : Rat) * (vector index : Rat) ≤ norm (rationalize vector) := by
  change (vector index : Rat) * (vector index : Rat) ≤
    ∑ column, (vector column : Rat) * (vector column : Rat)
  exact Finset.single_le_sum
    (fun column _ => mul_self_nonneg (vector column : Rat))
    (Finset.mem_univ index)

theorem bounded_coordinates_of_norm_lt_square {n radius : Nat}
    (vector : Fin n → Int) (positive : 0 < radius)
    (short : norm (rationalize vector) < (radius : Rat) ^ 2) :
    ∀ index, |vector index| ≤ (radius : Int) := by
  intro index
  have coordinate := coordinate_square_le_norm vector index
  have radiusPositive : 0 < (radius : Rat) := by exact_mod_cast positive
  have absoluteNonnegative : 0 ≤ (((|vector index| : Int) : Rat)) := by
    exact_mod_cast (abs_nonneg (vector index))
  have squareIdentity : (((|vector index| : Int) : Rat)) ^ 2 =
      (vector index : Rat) ^ 2 := by
    simp [sq_abs]
  have smallAbsolute : (((|vector index| : Int) : Rat)) < (radius : Rat) := by
    by_contra notSmall
    have large : (radius : Rat) ≤ (((|vector index| : Int) : Rat)) := le_of_not_gt notSmall
    nlinarith [squareIdentity]
  exact_mod_cast smallAbsolute.le

theorem direction_gap_of_finite_box {m n radius : Nat}
    (basis : Fin m → Fin n → Int) (vector : Fin n → Int)
    (positive : 0 < radius)
    (threshold : LllQualityNorms62.alpha ^ (m - 1) * norm (rationalize vector) <
      (radius : Rat) ^ 2)
    (checked : ∀ competitor ∈ coordinateBox n radius,
      competitor ∈ IntegerLatticeRowOperations.lattice basis →
      (¬∃ multiple : Int, competitor = multiple • vector) →
      LllQualityNorms62.alpha ^ (m - 1) * norm (rationalize vector) <
        norm (rationalize competitor)) :
    LllPrimitiveExposure62.DirectionGap basis vector := by
  intro competitor member outside
  by_cases short : norm (rationalize competitor) < (radius : Rat) ^ 2
  · exact checked competitor
      (mem_coordinateBox_of_bounds competitor
        (bounded_coordinates_of_norm_lt_square competitor positive short))
      member outside
  · exact lt_of_lt_of_le threshold (le_of_not_gt short)

end Cryptopals.LllFiniteDirectionGap62
