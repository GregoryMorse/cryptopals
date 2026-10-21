import SchoofProjectiveGroup
import SchoofFrobeniusPoint

/-! The source-shaped double-and-add loop over certified Jacobian points. -/
namespace Cryptopals.SchoofProjectiveScale

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K] [DecidableEq K]

structure Certified (a b : K) where
  raw : Point K
  onCurve : ∀ _h : raw.z ≠ 0,
    (shortCurve a b).Nonsingular
      (raw.x / raw.z ^ 2) (raw.y / raw.z ^ 3)

def decoded {a b : K} (point : Certified a b) : (shortCurve a b).Point :=
  decode a b point.raw point.onCurve

def zero (a b : K) : Certified a b :=
  ⟨infinity, by simp [infinity]⟩

theorem decoded_zero (a b : K) : decoded (zero a b) = 0 := by
  simp [decoded, zero, decode, infinity]

/-- The trace host begins with the finite Jacobian representative `(x,y,1)`
    of each torsion point. -/
def affineCertified (a b x y : K)
    (onCurve : (shortCurve a b).Nonsingular x y) : Certified a b :=
  ⟨⟨x, y, 1⟩, by
    intro _
    simpa using onCurve⟩

theorem decoded_affineCertified (a b x y : K)
    (onCurve : (shortCurve a b).Nonsingular x y) :
    decoded (affineCertified a b x y onCurve) =
      WeierstrassCurve.Affine.Point.some x y onCurve := by
  simp [decoded, affineCertified, decode]

/-- Build the host's `(x^p,y^p,1)` representative using the concrete
    coordinate Frobenius theorem, retaining its on-curve certificate. -/
noncomputable def frobeniusCertified
    (a b : ℤ) {F : Type*} [Field F] [DecidableEq F]
    (p : ℕ) [CharP F p] [Fact (Nat.Prime p)]
    (x y : F)
    (onCurve : (shortCurve (a : F) (b : F)).Nonsingular x y) :
    Certified (a : F) (b : F) :=
  affineCertified (a : F) (b : F) (x ^ p) (y ^ p)
    (Classical.choose (SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := F) a b p x y onCurve))

theorem decoded_frobeniusCertified
    (a b : ℤ) {F : Type*} [Field F] [DecidableEq F]
    (p : ℕ) [CharP F p] [Fact (Nat.Prime p)]
    (x y : F)
    (onCurve : (shortCurve (a : F) (b : F)).Nonsingular x y) :
    decoded (frobeniusCertified a b p x y onCurve) =
      SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p
        (decoded (affineCertified (a : F) (b : F) x y onCurve)) := by
  rw [frobeniusCertified, decoded_affineCertified,
    decoded_affineCertified]
  exact (Classical.choose_spec
    (SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := F) a b p x y onCurve)).symm

/-- The host's second coordinate-power step, again with an on-curve
    certificate constructed from the Frobenius theorem. -/
noncomputable def frobeniusTwiceCertified
    (a b : ℤ) {F : Type*} [Field F] [DecidableEq F]
    (p : ℕ) [CharP F p] [Fact (Nat.Prime p)]
    (x y : F)
    (onCurve : (shortCurve (a : F) (b : F)).Nonsingular x y) :
    Certified (a : F) (b : F) :=
  frobeniusCertified a b p (x ^ p) (y ^ p)
    (Classical.choose (SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := F) a b p x y onCurve))

theorem decoded_frobeniusTwiceCertified
    (a b : ℤ) {F : Type*} [Field F] [DecidableEq F]
    (p : ℕ) [CharP F p] [Fact (Nat.Prime p)]
    (x y : F)
    (onCurve : (shortCurve (a : F) (b : F)).Nonsingular x y) :
    decoded (frobeniusTwiceCertified a b p x y onCurve) =
      SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p
        (SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p
          (decoded (affineCertified (a : F) (b : F) x y onCurve))) := by
  unfold frobeniusTwiceCertified
  rw [decoded_frobeniusCertified]
  congr 1
  exact decoded_frobeniusCertified a b p x y onCurve

theorem affineCertified_psi3_order (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (SchoofTorsionRing.hostPsi3 a b).eval x = 0) :
    addOrderOf (decoded (affineCertified a b x y onCurve)) = 3 := by
  rw [decoded_affineCertified]
  exact hostPsi3_root_exact_order_three a b x y onCurve
    twoNonzero nonsingular root

def add {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (left right : Certified a b) : Certified a b :=
  ⟨addHost a left.raw right.raw,
    host_add_onCurve a b left.raw right.raw twoNonzero
      left.onCurve right.onCurve⟩

theorem decoded_add {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (left right : Certified a b) :
    decoded (add twoNonzero left right) =
      decoded left + decoded right := by
  exact decode_host_add_eq_group a b left.raw right.raw twoNonzero
    left.onCurve right.onCurve

theorem doubleHost_onCurve (a b : K) [(shortCurve a b).IsElliptic]
    (point : Point K) (twoNonzero : (2 : K) ≠ 0)
    (onCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3))
    (finite : (doubleHost a point).z ≠ 0) :
    (shortCurve a b).Nonsingular
      ((doubleHost a point).x / (doubleHost a point).z ^ 2)
      ((doubleHost a point).y / (doubleHost a point).z ^ 3) := by
  by_cases pointZero : point.z = 0
  · have outputZero : (doubleHost a point).z = 0 := by
      simp [doubleHost, pointZero, infinity]
    exact False.elim (finite outputZero)
  · exact affine_eq_group_onCurve a b _ _
      (host_double_eq_group a b point pointZero twoNonzero
        (onCurve pointZero)) finite

def double {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (point : Certified a b) : Certified a b :=
  ⟨doubleHost a point.raw,
    doubleHost_onCurve a b point.raw twoNonzero point.onCurve⟩

theorem decoded_double {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (point : Certified a b) :
    decoded (double twoNonzero point) = decoded point + decoded point := by
  apply groupAffine_injective a b
  simp only [decoded, double]
  rw [groupAffine_decode]
  by_cases pointZero : point.raw.z = 0
  · simp [doubleHost_affine_infinity a point.raw (Or.inl pointZero),
      decode, pointZero, groupAffine]
  · simpa only [decode, pointZero, dite_false] using
      (host_double_eq_group a b point.raw pointZero twoNonzero
        (point.onCurve pointZero))

/-- The host loop: consume the low bit, double the base, then shift right. -/
def scaleLoop {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (scalar : Nat) (acc base : Certified a b) : Certified a b :=
  if scalar = 0 then acc
  else
    scaleLoop twoNonzero (scalar / 2)
      (if scalar % 2 = 1 then add twoNonzero acc base else acc)
      (double twoNonzero base)
termination_by scalar
decreasing_by omega

private theorem bit_step {G : Type*} [AddCommGroup G]
    (scalar : Nat) (acc base : G) :
    (if scalar % 2 = 1 then acc + base else acc) +
        (scalar / 2) • (base + base) = acc + scalar • base := by
  have doubled : (scalar / 2) • (base + base) =
      (2 * (scalar / 2)) • base := by
    simp [two_mul, add_nsmul]
  by_cases bit : scalar % 2 = 1
  · have scalarEq : scalar = 1 + 2 * (scalar / 2) := by omega
    simp only [bit, ite_true, doubled]
    conv_rhs => rw [scalarEq, add_nsmul]
    simp only [one_nsmul]
    ac_rfl
  · have scalarEq : scalar = 2 * (scalar / 2) := by omega
    simp only [bit, ite_false, doubled]
    conv_rhs => rw [scalarEq]

theorem decoded_scaleLoop {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (scalar : Nat) (acc base : Certified a b) :
    decoded (scaleLoop twoNonzero scalar acc base) =
      decoded acc + scalar • decoded base := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      by_cases empty : scalar = 0
      · subst scalar
        simp [scaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        rw [scaleLoop, ite_eq_right empty]
        rw [ih (scalar / 2) smaller]
        rw [decoded_double]
        by_cases bit : scalar % 2 = 1
        · simp only [bit, ite_true, decoded_add]
          simpa [bit] using bit_step scalar (decoded acc) (decoded base)
        · simp only [bit, ite_false]
          simpa [bit] using bit_step scalar (decoded acc) (decoded base)

def scale {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (scalar : Nat) (base : Certified a b) : Certified a b :=
  scaleLoop twoNonzero scalar (zero a b) base

theorem decoded_scale {a b : K} [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (scalar : Nat) (base : Certified a b) :
    decoded (scale twoNonzero scalar base) = scalar • decoded base := by
  rw [scale, decoded_scaleLoop, decoded_zero, zero_add]

/-- The complete host-shaped odd-prime trace scan: build `pi²(P) + [p mod
    ell]P`, then compare against every `[t]pi(P)` using Jacobian equality.
    The only remaining mathematical input is the true Frobenius trace
    equation and exact torsion orders. -/
theorem certified_trace_scan_singleton {a b : K}
    [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (ell characteristic actual : Nat)
    (point frobenius twice : Certified a b)
    (pointOrder : addOrderOf (decoded point) = ell)
    (imageOrder : addOrderOf (decoded frobenius) = ell)
    (actualBound : actual < ell)
    (traceEquation : decoded twice + characteristic • decoded point =
      actual • decoded frobenius) :
    Cryptopals.SchoofTraceCRT.matchingTraces ell
      (fun candidate => decide (samePoint
        (add twoNonzero twice
          (scale twoNonzero (characteristic % ell) point)).raw
        (scale twoNonzero candidate frobenius).raw)) = [actual] := by
  have reducedScalar :
      (characteristic % ell) • decoded point =
        characteristic • decoded point := by
    simpa only [pointOrder] using
      (mod_addOrderOf_nsmul (decoded point) characteristic)
  have targetMeaning :
      decoded (add twoNonzero twice
        (scale twoNonzero (characteristic % ell) point)) =
        decoded twice + characteristic • decoded point := by
    rw [decoded_add, decoded_scale, reducedScalar]
  exact projective_trace_scan_singleton a b ell characteristic actual
    (decoded point) (decoded frobenius) (decoded twice)
    (add twoNonzero twice (scale twoNonzero (characteristic % ell) point)).raw
    (fun candidate => (scale twoNonzero candidate frobenius).raw)
    (add twoNonzero twice (scale twoNonzero
      (characteristic % ell) point)).onCurve
    (fun candidate => (scale twoNonzero candidate frobenius).onCurve)
    targetMeaning
    (by intro candidate _; exact decoded_scale twoNonzero candidate frobenius)
    imageOrder actualBound traceEquation

/-- Prime torsion plus an injective Frobenius point map supply both exact
    order premises of the host-shaped scan. -/
theorem certified_trace_scan_of_prime_torsion {a b : K}
    [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (ell characteristic actual : Nat)
    (prime : Nat.Prime ell)
    (point frobenius twice : Certified a b)
    (frobeniusMap : (shortCurve a b).Point →+
      (shortCurve a b).Point)
    (frobeniusInjective : Function.Injective frobeniusMap)
    (frobeniusMeaning : decoded frobenius =
      frobeniusMap (decoded point))
    (pointNonzero : decoded point ≠ 0)
    (torsion : ell • decoded point = 0)
    (actualBound : actual < ell)
    (traceEquation : decoded twice + characteristic • decoded point =
      actual • decoded frobenius) :
    Cryptopals.SchoofTraceCRT.matchingTraces ell
      (fun candidate => decide (samePoint
        (add twoNonzero twice
          (scale twoNonzero (characteristic % ell) point)).raw
        (scale twoNonzero candidate frobenius).raw)) = [actual] := by
  have pointOrder : addOrderOf (decoded point) = ell :=
    SchoofTraceCRT.prime_torsion_exact_order ell prime
      (decoded point) pointNonzero torsion
  have imageOrder : addOrderOf (decoded frobenius) = ell := by
    rw [frobeniusMeaning,
      SchoofTraceCRT.add_order_preserved_by_injective_map
        frobeniusMap frobeniusInjective]
    exact pointOrder
  exact certified_trace_scan_singleton twoNonzero ell characteristic actual
    point frobenius twice pointOrder imageOrder actualBound traceEquation

/-- The actual host `psi_3` root supplies the point-order premise of the
    complete Jacobian trace scan. An injective Frobenius map transports this
    order to its image; no abstract torsion certificate is required. -/
theorem certified_psi3_trace_scan {a b x y : K}
    [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (root : (SchoofTorsionRing.hostPsi3 a b).eval x = 0)
    (characteristic actual : Nat)
    (frobenius twice : Certified a b)
    (frobeniusMap : (shortCurve a b).Point →+
      (shortCurve a b).Point)
    (frobeniusInjective : Function.Injective frobeniusMap)
    (frobeniusMeaning : decoded frobenius =
      frobeniusMap (decoded (affineCertified a b x y onCurve)))
    (actualBound : actual < 3)
    (traceEquation : decoded twice +
      characteristic • decoded (affineCertified a b x y onCurve) =
      actual • decoded frobenius) :
    Cryptopals.SchoofTraceCRT.matchingTraces 3
      (fun candidate => decide (samePoint
        (add twoNonzero twice
          (scale twoNonzero (characteristic % 3)
            (affineCertified a b x y onCurve))).raw
        (scale twoNonzero candidate frobenius).raw)) = [actual] := by
  have pointOrder := affineCertified_psi3_order a b x y onCurve
    twoNonzero nonsingular root
  have imageOrder : addOrderOf (decoded frobenius) = 3 := by
    rw [frobeniusMeaning,
      SchoofTraceCRT.add_order_preserved_by_injective_map
        frobeniusMap frobeniusInjective]
    exact pointOrder
  exact certified_trace_scan_singleton twoNonzero 3 characteristic actual
    (affineCertified a b x y onCurve) frobenius twice pointOrder imageOrder
    actualBound traceEquation

/-- Specialize the certified `psi_3` scan to the actual coordinate-power
    Frobenius of an integer-defined curve in characteristic `p`. -/
theorem certified_psi3_frobenius_trace_scan
    (a b : ℤ) {F : Type*} [Field F] [DecidableEq F]
    (p : ℕ) [CharP F p] [Fact (Nat.Prime p)]
    [((shortCurve (a : F) (b : F))).IsElliptic]
    (x y : F)
    (onCurve : (shortCurve (a : F) (b : F)).Nonsingular x y)
    (twoNonzero : (2 : F) ≠ 0)
    (nonsingular : 4 * (a : F) ^ 3 + 27 * (b : F) ^ 2 ≠ 0)
    (root : (SchoofTorsionRing.hostPsi3 (a : F) (b : F)).eval x = 0)
    (actual : Nat) (actualBound : actual < 3)
    (frobenius twice : Certified (a : F) (b : F))
    (frobeniusMeaning : decoded frobenius =
      SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p
        (decoded (affineCertified (a : F) (b : F) x y onCurve)))
    (traceEquation : decoded twice +
      p • decoded (affineCertified (a : F) (b : F) x y onCurve) =
      actual • decoded frobenius) :
    Cryptopals.SchoofTraceCRT.matchingTraces 3
      (fun candidate => decide (samePoint
        (add twoNonzero twice
          (scale twoNonzero (p % 3)
            (affineCertified (a : F) (b : F) x y onCurve))).raw
        (scale twoNonzero candidate frobenius).raw)) = [actual] := by
  exact certified_psi3_trace_scan onCurve twoNonzero nonsingular root
    p actual frobenius twice
    (SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p)
    (SchoofFrobeniusPoint.shortCurveFrobenius_injective (K := F) a b p)
    frobeniusMeaning actualBound traceEquation

/-- The `ell=3` scan with all three host representatives constructed from
    the coordinates `(x,y)`, `(x^p,y^p)`, and `(x^(p²),y^(p²))`. Only the
    genuine Frobenius characteristic equation remains as a premise. -/
theorem certified_psi3_coordinate_trace_scan
    (a b : ℤ) {F : Type*} [Field F] [DecidableEq F]
    (p : ℕ) [CharP F p] [Fact (Nat.Prime p)]
    [((shortCurve (a : F) (b : F))).IsElliptic]
    (x y : F)
    (onCurve : (shortCurve (a : F) (b : F)).Nonsingular x y)
    (twoNonzero : (2 : F) ≠ 0)
    (nonsingular : 4 * (a : F) ^ 3 + 27 * (b : F) ^ 2 ≠ 0)
    (root : (SchoofTorsionRing.hostPsi3 (a : F) (b : F)).eval x = 0)
    (actual : Nat) (actualBound : actual < 3)
    (traceEquation :
      SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p
          (SchoofFrobeniusPoint.shortCurveFrobenius (K := F) a b p
            (decoded (affineCertified (a : F) (b : F) x y onCurve))) +
        p • decoded (affineCertified (a : F) (b : F) x y onCurve) =
        actual • (SchoofFrobeniusPoint.shortCurveFrobenius
          (K := F) a b p
            (decoded (affineCertified (a : F) (b : F) x y onCurve)))) :
    Cryptopals.SchoofTraceCRT.matchingTraces 3
      (fun candidate => decide (samePoint
        (add twoNonzero (frobeniusTwiceCertified a b p x y onCurve)
          (scale twoNonzero (p % 3)
            (affineCertified (a : F) (b : F) x y onCurve))).raw
        (scale twoNonzero candidate
          (frobeniusCertified a b p x y onCurve)).raw)) = [actual] := by
  apply certified_psi3_frobenius_trace_scan a b p x y onCurve
    twoNonzero nonsingular root actual actualBound
    (frobeniusCertified a b p x y onCurve)
    (frobeniusTwiceCertified a b p x y onCurve)
  · exact decoded_frobeniusCertified a b p x y onCurve
  · rw [decoded_frobeniusTwiceCertified,
      decoded_frobeniusCertified]
    exact traceEquation

end Cryptopals.SchoofProjectiveScale
