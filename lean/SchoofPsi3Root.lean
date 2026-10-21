import SchoofPsi3Initial
import SchoofProjectiveGroup

/-! From the exact normalized integer ψ₃ array to a point of order three
    over any extension field of the prime field. -/
namespace Cryptopals.SchoofPsi3Root

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofCheckedDecision
open Cryptopals.SchoofProjectiveGroup
open Polynomial

variable {E : Type*} [Field E]

/-- A field extension preserves the characteristic and short-curve
    discriminant conditions used by the source ψ₃ proof. -/
theorem extension_psi3_conditions (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (hom : ZMod p →+* E) :
    (2 : E) ≠ 0 ∧
      4 * (hom (a : ZMod p)) ^ 3 +
        27 * (hom (b : ZMod p)) ^ 2 ≠ 0 := by
  have injective : Function.Injective hom := RingHom.injective hom
  have twoBase : (2 : ZMod p) ≠ 0 := by
    intro zero
    have divides : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp zero
    have bound : p ≤ 2 := Nat.le_of_dvd (by decide : 0 < 2) divides
    omega
  constructor
  · have mappedTwo : hom (2 : ZMod p) ≠ hom 0 := injective.ne twoBase
    simpa only [map_ofNat, map_zero] using mappedTwo
  · have mapped := injective.ne nonsingularBase
    simpa only [map_add, map_mul, map_pow, map_ofNat, map_zero] using mapped

/-- The prime-field discriminant condition supplies the elliptic-curve
    group instance after any field extension. -/
theorem extension_shortCurve_isElliptic (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (hom : ZMod p →+* E) :
    (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).IsElliptic := by
  obtain ⟨twoNonzero, nonsingularE⟩ :=
    extension_psi3_conditions p a b large nonsingularBase hom
  have delta :
      (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
        (hom (b : ZMod p))).Δ =
        -16 * (4 * (hom (a : ZMod p)) ^ 3 +
          27 * (hom (b : ZMod p)) ^ 2) := by
    simp [QuadraticTwistCount.shortCurve, WeierstrassCurve.Δ,
      WeierstrassCurve.b₂, WeierstrassCurve.b₄,
      WeierstrassCurve.b₆, WeierstrassCurve.b₈]
    ring
  refine ⟨?_⟩
  rw [delta]
  apply isUnit_iff_ne_zero.mpr
  have sixteenNonzero : (16 : E) ≠ 0 := by
    simpa only [show (2 : E) ^ 4 = 16 by norm_num] using
      pow_ne_zero 4 twoNonzero
  exact mul_ne_zero (neg_ne_zero.mpr sixteenNonzero) nonsingularE

theorem psi3_raw_eval₂ (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (hom : ZMod p →+* E) (x : E) :
    (fromCoefficients (castCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3])).eval₂ hom x =
      (hostPsi3 (hom (a : ZMod p)) (hom (b : ZMod p))).eval x := by
  have evalInt (z : Int) :
      ((z : Polynomial (ZMod p))).eval₂ hom x = hom (z : ZMod p) := by
    have castEq : (z : Polynomial (ZMod p)) = C (z : ZMod p) :=
      (map_intCast (C : ZMod p →+* Polynomial (ZMod p)) z).symm
    rw [castEq, Polynomial.eval₂_C]
  rw [integer_psi3_base]
  simp [hostPsi3, Polynomial.eval₂_add, Polynomial.eval₂_mul,
    Polynomial.eval₂_pow, Polynomial.eval₂_X,
    evalInt, map_ofNat, map_intCast]

/-- A root of the host's normalized monic ψ₃ array remains a root of its
    raw five-cell polynomial after specialization to any extension field. -/
theorem normalized_psi3_root_is_raw (p : Nat) [Fact (Nat.Prime p)]
    (a b inverse3 : Int) (initial : List Int)
    (inverseLaw : (3 : ZMod p) * (inverse3 : ZMod p) = 1)
    (decomposition : normalizeIntegerCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1])
    (hom : ZMod p →+* E) (x : E)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
      hom x = 0) :
    (fromCoefficients (castCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3])).eval₂ hom x = 0 := by
  let raw := fromCoefficients (castCoefficients p
    [-a * a, 12 * b, 6 * a, 0, 3])
  have normalized :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        raw * C (inverse3 : ZMod p) := by
    rw [← decomposition]
    exact normalized_polynomial_is_scaled p _ inverse3
  rw [normalized, Polynomial.eval₂_mul, Polynomial.eval₂_C] at root
  have mappedLaw : (3 : E) * hom (inverse3 : ZMod p) = 1 := by
    have h := congrArg hom inverseLaw
    simpa only [map_mul, map_one, map_ofNat] using h
  have inverseNonzero : hom (inverse3 : ZMod p) ≠ 0 := by
    intro zero
    rw [zero, mul_zero] at mappedLaw
    exact one_ne_zero mappedLaw.symm
  exact (mul_eq_zero.mp root).resolve_right inverseNonzero

/-- Every extension-field curve point above a root of the literal monic
    host array has exact order three. This closes the source-array side of
    the ψ₃ root-to-torsion obligation. -/
theorem normalized_psi3_root_exact_order_three [DecidableEq E] (p : Nat)
    [Fact (Nat.Prime p)] (a b inverse3 : Int) (initial : List Int)
    (inverseLaw : (3 : ZMod p) * (inverse3 : ZMod p) = 1)
    (decomposition : normalizeIntegerCoefficients p
      [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1])
    (hom : ZMod p →+* E) (x y : E)
    [(QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).IsElliptic]
    (point : (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).Nonsingular x y)
    (twoNonzero : (2 : E) ≠ 0)
    (nonsingular : 4 * (hom (a : ZMod p)) ^ 3 +
      27 * (hom (b : ZMod p)) ^ 2 ≠ 0)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
      hom x = 0) :
    addOrderOf (WeierstrassCurve.Affine.Point.some x y point) = 3 := by
  have rawRoot := normalized_psi3_root_is_raw p a b inverse3 initial
    inverseLaw decomposition hom x root
  have classicalRoot :
      (hostPsi3 (hom (a : ZMod p)) (hom (b : ZMod p))).eval x = 0 := by
    rw [← psi3_raw_eval₂ p a b hom x]
    exact rawRoot
  exact hostPsi3_root_exact_order_three _ _ x y point twoNonzero
    nonsingular classicalRoot

/-- The host's manual ψ₃ normalization has a concrete witness whose
    derivative and cubic-unit checks succeed, and every extension-field
    point at a root of that same array has exact order three. -/
theorem psi3_source_checks_and_exact_order_three [DecidableEq E] (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int) (large : 3 < p)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (hom : ZMod p →+* E) :
    ∃ inverse3 initial,
      manualInverseInt p 3 = some inverse3 ∧
      normalizeIntegerCoefficients p
        [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1] ∧
      initial.length = 4 ∧
      CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial (normalizeFieldArray p [b, a, 0, 1]) ∧
      ∀ (x y : E)
        (point : (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
          (hom (b : ZMod p))).Nonsingular x y),
        (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂
          hom x = 0 →
        addOrderOf (WeierstrassCurve.Affine.Point.some x y point) = 3 := by
  obtain ⟨inverse3, initial, found, inverseLaw, decomposition,
    length, _⟩ := SchoofPsi3Initial.psi3_monic_array p a b large
  obtain ⟨inverse3', initial', found', decomposition', length',
    derivativeChecked, cubicChecked⟩ :=
    SchoofPsi3Initial.psi3_initial_checks p a b large nonsingularBase
  have inverseEq : inverse3' = inverse3 := by
    rw [found] at found'
    exact Option.some.inj found'.symm
  subst inverse3'
  have initialEq : initial' = initial := by
    rw [decomposition] at decomposition'
    exact List.append_cancel_right decomposition'.symm
  subst initial'
  obtain ⟨twoNonzero, nonsingularE⟩ :=
    extension_psi3_conditions p a b large nonsingularBase hom
  have elliptic : (QuadraticTwistCount.shortCurve (hom (a : ZMod p))
      (hom (b : ZMod p))).IsElliptic :=
    extension_shortCurve_isElliptic p a b large nonsingularBase hom
  refine ⟨inverse3, initial, found, decomposition, length,
    derivativeChecked, cubicChecked, ?_⟩
  intro x y point root
  exact @normalized_psi3_root_exact_order_three E _ _ p _ a b inverse3
    initial inverseLaw decomposition hom x y elliptic point twoNonzero
    nonsingularE root

end Cryptopals.SchoofPsi3Root
