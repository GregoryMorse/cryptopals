import P256OrderPrime
import P256GeneratorOrder
import CurveCardinalityHasseBound

set_option autoImplicit false

/-! The actual standard curve order from a checked generator period,
recursive primality, the proved Hasse bound and Lagrange. No point-count
or annihilator certificate is assumed. -/
namespace Cryptopals.P256CurveCardinality

open P256CurveParameters
open P256CarryFault (prime)

instance finite_points : Finite curve.Point := by
  classical
  have : Finite {xy : Field × Field // curve.Nonsingular xy.fst xy.snd} := inferInstance
  have : Finite (WithZero {xy : Field × Field // curve.Nonsingular xy.fst xy.snd}) := by
    change Finite (Option {xy : Field × Field // curve.Nonsingular xy.fst xy.snd})
    infer_instance
  exact Finite.of_equiv _ curve.nonsingularPointEquiv.symm

theorem generator_exact_order : addOrderOf generator = order := by
  have : Fact order.Prime := ⟨P256OrderPrime.order_prime⟩
  exact addOrderOf_eq_prime P256GeneratorOrder.generator_period generator_nonzero

theorem hasse_square :
    ((Nat.card curve.Point : Int) - ((prime : Int) + 1)) ^ 2 ≤ 4 * (prime : Int) := by
  have bound := CurveCardinalityHasseBound.hasse (curve : WeierstrassCurve Field)
  simpa only [Nat.card_eq_fintype_card, ZMod.card] using bound

theorem cardinality_positive : 0 < Nat.card curve.Point := Nat.card_pos

theorem cardinality_upper : Nat.card curve.Point < 2 * order := by
  have bound := hasse_square
  have separation : ((2 * order : Nat) : Int) - ((prime : Int) + 1) > 0 := by decide
  have squareSeparation : 4 * (prime : Int) <
      (((2 * order : Nat) : Int) - ((prime : Int) + 1)) ^ 2 := by decide
  by_contra notBelow
  have large : ((2 * order : Nat) : Int) ≤ Nat.card curve.Point := by exact_mod_cast (Nat.le_of_not_gt notBelow)
  nlinarith

theorem order_divides_cardinality : order ∣ Nat.card curve.Point := by
  rw [← generator_exact_order]
  exact addOrderOf_dvd_natCard generator

theorem unique_positive_multiple (modulus value : Nat) (valuePositive : 0 < value)
    (multiple : modulus ∣ value) (below : value < 2 * modulus) : value = modulus := by
  obtain ⟨factor, equation⟩ := multiple
  have factorPositive : 0 < factor := by
    by_contra notPositive
    have zero : factor = 0 := by omega
    rw [equation, zero, Nat.mul_zero] at valuePositive
    omega
  have factorBound : factor < 2 := by nlinarith
  have one : factor = 1 := by omega
  simpa only [one, Nat.mul_one] using equation

theorem curve_order : Nat.card curve.Point = order :=
  unique_positive_multiple order _ cardinality_positive order_divides_cardinality cardinality_upper

theorem every_point_period (point : curve.Point) : order • point = 0 := by
  rw [← curve_order]
  exact addOrderOf_dvd_iff_nsmul_eq_zero.mp (addOrderOf_dvd_natCard point)

theorem nonzero_exact_order (point : curve.Point) (nonzero : point ≠ 0) : addOrderOf point = order := by
  have : Fact order.Prime := ⟨P256OrderPrime.order_prime⟩
  exact addOrderOf_eq_prime (every_point_period point) nonzero

end Cryptopals.P256CurveCardinality
