import ConcreteCyclicCoordinate61

set_option autoImplicit false

namespace Cryptopals.ConcreteCyclicAction61

open ConcreteCurve ConcreteCyclicCoordinate61

theorem scalarPoint_injective : Function.Injective scalarPoint := by
  intro left right same
  have naturalInjective :
      Set.InjOn (fun value : Nat => value • challenge60BasePoint)
        (Set.Iio challenge60Order) := by
    simpa [challenge60_base_exact_order] using
      (nsmul_injOn_Iio_addOrderOf (x := challenge60BasePoint))
  have values : left.val = right.val :=
    naturalInjective (ZMod.val_lt left) (ZMod.val_lt right) same
  exact (ZMod.val_injective challenge60Order) values

/-- Multiplication in the prime-order residue group is scalar multiplication
    of the corresponding actual curve point. -/
theorem scalarPoint_mul (left right : Scalar) :
    scalarPoint (left * right) = left.val • scalarPoint right := by
  change (left * right).val • challenge60BasePoint =
    left.val • (right.val • challenge60BasePoint)
  rw [ZMod.val_mul]
  have period := mod_addOrderOf_nsmul challenge60BasePoint
    (left.val * right.val)
  rw [challenge60_base_exact_order] at period
  rw [period, mul_nsmul]
  rw [← mul_nsmul, ← mul_nsmul, Nat.mul_comm]

theorem scalarPoint_smul (left right : Scalar) :
    scalarPoint (left • right) = left.val • scalarPoint right := by
  change scalarPoint (left * right) = left.val • scalarPoint right
  exact scalarPoint_mul left right

theorem curveCoordinate_linear (u v base publicPoint : Scalar) :
    curveCoordinate (u • base + v • publicPoint) =
      ConcreteCurveX61.xCoordinate
        (u.val • scalarPoint base + v.val • scalarPoint publicPoint) := by
  unfold curveCoordinate
  rw [scalarPoint_add, scalarPoint_smul, scalarPoint_smul]

end Cryptopals.ConcreteCyclicAction61
