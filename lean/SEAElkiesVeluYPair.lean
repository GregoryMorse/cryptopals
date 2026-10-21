import SEAElkiesVeluPair
import SEAVeluPairYAlgebra

set_option autoImplicit false

/-! Transport the opposite-point rational y identity to genuine translated
points of a short Weierstrass curve. -/
namespace Cryptopals.SEAElkiesVeluYPair

open SEAElkiesVeluPair SEAVeluPairYAlgebra
open QuadraticTwistCount SEAElkiesCyclicKernel
open WeierstrassCurve WeierstrassCurve.Affine

theorem short_translation_y_slope {K : Type*} [Field K] [DecidableEq K]
    (a b u v : K) [(shortCurve a b).IsElliptic]
    (h : ((shortCurve a b)⁄K).toAffine.Nonsingular u v) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    translation W (.some u v h) W.genericY =
      translatedY W.genericX W.genericY (A u) (A v) := by
  dsimp only
  let W := shortCurve a b
  let A := algebraMap K W.FunctionField
  rw [translation_apply_genericY_some,
    slope_of_X_ne (genericX_ne_algebraMap W u)]
  have ha1 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₁ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  have ha2 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₂ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  have ha3 : (((shortCurve a b)⁄(shortCurve a b).FunctionField).toAffine).a₃ = 0 := by
    change algebraMap K (shortCurve a b).FunctionField (0 : K) = 0
    simp
  simp only [addY, negY, negAddY, addX, ha1, ha2, ha3,
    zero_mul, add_zero, sub_zero]
  unfold translatedY
  ring

theorem short_translation_y_pair_rational {K : Type*}
    [Field K] [DecidableEq K]
    (a b u v : K) [(shortCurve a b).IsElliptic]
    (h : ((shortCurve a b)⁄K).toAffine.Nonsingular u v) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    translation W (.some u v h) W.genericY +
      translation W (-Point.some u v h) W.genericY =
      W.genericY *
        (-(2 * (3 * (A u) ^ 2 + A a) / (W.genericX - A u) ^ 2) -
          8 * ((A u) ^ 3 + A a * A u + A b) /
            (W.genericX - A u) ^ 3) := by
  dsimp only
  let W := shortCurve a b
  let A := algebraMap K W.FunctionField
  have hneg : ((W⁄K).toAffine).Nonsingular u (-v) := by
    simpa [negY, W, shortCurve] using
      (((W⁄K).toAffine.nonsingular_neg u v).mpr h)
  have hn : -(Point.some u v h : (W⁄K).toAffine.Point) =
      Point.some u (-v) hneg := by
    change Point.some u ((W⁄K).toAffine.negY u v)
        (((W⁄K).toAffine.nonsingular_neg u v).mpr h) =
      Point.some u (-v) hneg
    congr 1
    simp [negY, W, shortCurve]
  have hplus := short_translation_y_slope a b u v h
  have hminus := short_translation_y_slope a b u (-v) hneg
  have hsource : W.genericY ^ 2 = W.genericX ^ 3 +
      A a * W.genericX + A b := short_generic_equation a b
  have hkernel : (A v) ^ 2 = (A u) ^ 3 + A a * A u + A b := by
    simpa only [map_pow, map_add, map_mul] using
      congrArg A (short_basepoint_equation a b u v h)
  have hr := opposite_pair_y_rational
    (A a) (A b) W.genericX W.genericY (A u) (A v)
    hsource hkernel (genericX_ne_algebraMap W u)
  calc
    translation W (.some u v h) W.genericY +
        translation W (-Point.some u v h) W.genericY =
      translatedY W.genericX W.genericY (A u) (A v) +
        translatedY W.genericX W.genericY (A u) (-(A v)) := by
          rw [hn, hplus, hminus, map_neg]
    _ = _ := hr

theorem short_translation_y_pair_rational_point {K : Type*}
    [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (P : ((shortCurve a b)⁄K).toAffine.Point) (nonzero : P ≠ 0) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u := Point.xCoord P
    translation W P W.genericY + translation W (-P) W.genericY =
      W.genericY *
        (-(2 * (3 * (A u) ^ 2 + A a) / (W.genericX - A u) ^ 2) -
          8 * ((A u) ^ 3 + A a * A u + A b) /
            (W.genericX - A u) ^ 3) := by
  cases P with
  | zero => exact (nonzero rfl).elim
  | some u v h =>
      simpa only [Point.xCoord_some] using
        short_translation_y_pair_rational a b u v h

theorem short_velu_y_rational_kernel_sum {K : Type*}
    [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    veluY W (AddSubgroup.zmultiples point) =
      W.genericY + ∑ i : Fin d,
        W.genericY *
          (-(2 * (3 * (A (u i)) ^ 2 + A a) /
              (W.genericX - A (u i)) ^ 2) -
            8 * ((A (u i)) ^ 3 + A a * A (u i) + A b) /
              (W.genericX - A (u i)) ^ 3) := by
  dsimp only
  let W := shortCurve a b
  let A := algebraMap K W.FunctionField
  let _ := cyclicFintype point d order
  have paired := cyclic_subgroup_pair_sum point d order
    (fun Q => translation W Q W.genericY - A (Point.yCoord Q))
  have huniv :
      (@Finset.univ (AddSubgroup.zmultiples point)
        (cyclicFintype point d order)) =
      (@Finset.univ (AddSubgroup.zmultiples point)
        (Fintype.ofFinite (AddSubgroup.zmultiples point))) := by
    ext Q
    simp
  rw [huniv] at paired
  have hbase :
      (fun Q : ((W⁄K).toAffine.Point) =>
        translation W Q W.genericY - A (Point.yCoord Q)) 0 =
      W.genericY := by simp
  have hpair : ∀ i : Fin d,
      A (Point.yCoord (halfPoint point d i)) +
        A (Point.yCoord (-halfPoint point d i)) = 0 := by
    intro i
    have hneg : Point.yCoord (-halfPoint point d i) =
        -Point.yCoord (halfPoint point d i) := by
      rw [Point.yCoord_neg (half_point_nonzero point d order i)]
      simp [negY, shortCurve]
    rw [hneg, map_neg, add_neg_cancel]
  change veluY W (AddSubgroup.zmultiples point) = _
  change veluY W (AddSubgroup.zmultiples point) = _ at paired
  simp only [hbase] at paired
  calc
    veluY W (AddSubgroup.zmultiples point) =
        W.genericY + ∑ i : Fin d,
          (translation W (halfPoint point d i) W.genericY +
            translation W (-halfPoint point d i) W.genericY) := by
              rw [paired]
              apply congrArg (fun q => W.genericY + q)
              apply Finset.sum_congr rfl
              intro i _
              have hz := hpair i
              calc
                _ = translation W (halfPoint point d i) W.genericY +
                      translation W (-halfPoint point d i) W.genericY -
                        (A (Point.yCoord (halfPoint point d i)) +
                          A (Point.yCoord (-halfPoint point d i))) := by ring
                _ = _ := by rw [hz]; ring
    _ = _ := by
      congr 1
      apply Finset.sum_congr rfl
      intro i _
      exact short_translation_y_pair_rational_point a b
        (halfPoint point d i) (half_point_nonzero point d order i)

end Cryptopals.SEAElkiesVeluYPair
