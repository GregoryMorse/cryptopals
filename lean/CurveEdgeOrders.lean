module

public import CurveOrderIsolation
import Mathlib.Tactic.NormNum.Prime
import Mathlib.NumberTheory.LucasPrimality
import Mathlib.Data.List.Prime
import TauCeti.AlgebraicGeometry.EllipticCurve.PointCount

public section

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 65536
set_option maxHeartbeats 2000000

/-! Independent cardinalities for the eight curve counter cases. Seven use point
periods and Hasse. The remaining small curve is counted by direct enumeration. -/
namespace Cryptopals.CurveEdgeOrders

/-- Lucas certificate. Seven has order p - 1, whose full factorization
includes two copies of three. -/
theorem mersenne31_prime : Nat.Prime 2147483647 := by
  apply lucas_primality 2147483647 (7 : ZMod 2147483647) (by decide +kernel)
  intro q prime divides
  have product : 2147483647 - 1 = [2, 3, 3, 7, 11, 31, 151, 331].prod := by decide
  rw [product] at divides
  have member := mem_list_primes_of_dvd_prod prime.prime (by
    intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      exact Nat.prime_iff.mp (by norm_num)) divides
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide +kernel

abbrev shortCurve {K : Type*} [Field K] (a b : K) : WeierstrassCurve.Affine K :=
  ⟨0, 0, 0, a, b⟩

local instance : Fact (Nat.Prime 5) := ⟨by norm_num⟩
local instance : Fact (Nat.Prime 7) := ⟨by norm_num⟩
local instance : Fact (Nat.Prime 11) := ⟨by norm_num⟩
local instance : Fact (Nat.Prime 101) := ⟨by norm_num⟩
local instance : Fact (Nat.Prime 1009) := ⟨by norm_num⟩
local instance : Fact (Nat.Prime 8089) := ⟨by norm_num⟩
local instance : Fact (Nat.Prime 2147483647) := ⟨mersenne31_prime⟩

/-- Count actual points, including the point at infinity. -/
noncomputable abbrev order (p : Nat) [Fact p.Prime] (a b : ZMod p) :=
  Nat.card (shortCurve a b).Point

def witness {p : Nat} [Fact p.Prime] (a b x y : ZMod p)
    (smooth : (shortCurve a b).Δ ≠ 0) (onCurve : y ^ 2 = x ^ 3 + a * x + b) :
    (shortCurve a b).Point := by
  letI : (shortCurve a b).IsElliptic := ⟨isUnit_iff_ne_zero.mpr smooth⟩
  exact .some x y ((shortCurve a b).equation_iff_nonsingular.mp
    (((shortCurve a b).equation_iff x y).mpr (by simpa [shortCurve] using onCurve)))

/-- The arithmetic checks are all decidable in the kernel, including every
prime divisor of the indicated period, even when it is a prime power. -/
theorem certify {p : Nat} [Fact p.Prime] {a b : ZMod p} {proposed : Nat}
    (x y : ZMod p) (step radius : Nat)
    (smooth : (shortCurve a b).Δ ≠ 0) (onCurve : y ^ 2 = x ^ 3 + a * x + b)
    (positive : 0 < step)
    (period : step • witness a b x y smooth onCurve = 0)
    (primitive : ∀ q ∈ step.primeFactors, (step / q) • witness a b x y smooth onCurve ≠ 0)
    (rounding : 4 * p < (radius + 1) ^ 2)
    (candidate : step ∣ proposed)
    (left : proposed + radius < p + 1 + step)
    (right : p + 1 + radius < proposed + step) :
    order p a b = proposed := by
  let _ : (shortCurve a b).IsElliptic := ⟨isUnit_iff_ne_zero.mpr smooth⟩
  let W := shortCurve a b
  let _ : Finite (WithZero {xy : ZMod p × ZMod p // W.Nonsingular xy.1 xy.2}) := by
    change Finite (Option {xy : ZMod p × ZMod p // W.Nonsingular xy.1 xy.2})
    infer_instance
  let _ : Finite W.Point := Finite.of_equiv _ W.nonsingularPointEquiv.symm
  apply CurveOrderIsolation.of_period (witness a b x y smooth onCurve)
    step proposed radius positive period _ rounding candidate left right
  exact fun q prime divides =>
    primitive q (Nat.mem_primeFactors.mpr ⟨prime, divides, positive.ne'⟩)

theorem order_5 : order 5 0 1 = 6 := by
  apply certify 2 2 6 4 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

/-- The Hasse interval contains both five and ten. Here there are only
49 affine pairs, so count them directly and add the point at infinity. -/
theorem order_7 : order 7 1 1 = 5 := by
  let E := shortCurve (1 : ZMod 7) 1
  let _ : E.IsElliptic := ⟨isUnit_iff_ne_zero.mpr (by decide +kernel)⟩
  change Nat.card E.Point = 5
  rw [← WeierstrassCurve.pointCount_eq_card_point (E : WeierstrassCurve (ZMod 7)),
      WeierstrassCurve.pointCount_def]
  let _ : DecidablePred (fun z : ZMod 7 × ZMod 7 => E.Equation z.1 z.2) :=
    fun z => decidable_of_iff _ (E.equation_iff z.1 z.2).symm
  rw [Nat.card_eq_fintype_card]
  decide +kernel

theorem order_11 : order 11 1 1 = 14 := by
  apply certify 1 5 14 6 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

theorem order_101 : order 101 2 3 = 96 := by
  apply certify 85 97 32 20 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

theorem order_1009_1 : order 1009 1 1 = 1034 := by
  apply certify 253 9 94 63 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

theorem order_1009_2 : order 1009 2 3 = 1068 := by
  apply certify 319 222 178 63 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

theorem order_8089 : order 8089 1 1 = 8076 := by
  apply certify 6243 4754 673 179 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

theorem order_mersenne31 : order 2147483647 2 3 = 2147477024 := by
  apply certify 221453151 1766404030 554617 92681 (by decide +kernel) (by decide +kernel) <;>
    decide +kernel

end Cryptopals.CurveEdgeOrders
