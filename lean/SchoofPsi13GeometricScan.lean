import SchoofProjectiveTrace13Group
import SchoofPsi13AddFinal
import SchoofPsi13SourceAddHost
import SchoofPsi13SourcePointBridge
import SchoofPsi13ScanMeaning
import SchoofFrobeniusPoint

/-! Transport the checked Ψ₁₃ scan to actual curve points at every
    classical division root. -/
namespace Cryptopals.SchoofPsi13GeometricScan

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13JacobianMeaning
open Cryptopals.QuadraticTwistCount

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem geometric_scan_on_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : ((W.preΨ (13 : ℤ)).map
      (algebraMap (ZMod field) K)).eval x = 0)
    (curve : y ^ 2 = x ^ 3 +
      (algebraMap (ZMod field) K) (-95051 : ZMod field) * x +
        (algebraMap (ZMod field) K) (11279326 : ZMod field)) :
    ∃ first : (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Nonsingular (x ^ field) (y ^ field),
      ∃ second : (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Nonsingular
          (x ^ (field * field)) (y ^ (field * field)),
        WeierstrassCurve.Affine.Point.some
            (x ^ field) (y ^ field) first +
          WeierstrassCurve.Affine.Point.some
            (x ^ (field * field)) (y ^ (field * field)) second =
          WeierstrassCurve.Affine.Point.some x y point := by
  let hom := algebraMap (ZMod field) K
  have aEq : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have bEq : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) := by
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  obtain ⟨first, _⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (-95051) 11279326 field x y point
  obtain ⟨secondRaw, _⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (-95051) 11279326 field (x ^ field) (y ^ field) first
  have second : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular
        (x ^ (field * field)) (y ^ (field * field)) := by
    simpa only [pow_mul] using secondRaw
  refine ⟨first, second, ?_⟩
  have fastRoot := Cryptopals.SchoofPsi13RootBridge.fast_root_of_classical
    hom x root
  have curvePolynomial : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi13PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi13PowerBridge.cubic_denotation]
    simpa only [pow_two] using curve
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let p : Point K := denotePoint hom x y origin
  let image : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi13JacobianSource.first
  let image2 : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi13JacobianSource.second
  let totalPoint : Point K := denotePoint hom x y total
  have pEq : p = ⟨x, y, 1⟩ :=
    Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root hom x y
  have imageEq : image = ⟨x ^ field, y ^ field, 1⟩ :=
    Cryptopals.SchoofPsi13SourcePointBridge.first_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)
  have image2Eq : image2 =
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ :=
    Cryptopals.SchoofPsi13SourcePointBridge.second_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have pOnCurve : ∀ _h : p.z ≠ 0,
      (shortCurve a b).Nonsingular
        (p.x / p.z ^ 2) (p.y / p.z ^ 3) := by
    intro _
    simpa [a, b, pEq] using point
  have imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3) := by
    intro _
    simpa [a, b, imageEq] using first
  have image2OnCurve : ∀ _h : image2.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image2.x / image2.z ^ 2) (image2.y / image2.z ^ 3) := by
    intro _
    simpa [a, b, image2Eq] using second
  have totalFinite : totalPoint.z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt
      field hom x y Cryptopals.SchoofPsi13ScanData.totalZ ≠ 0
    exact Cryptopals.SchoofPsi13ScanUnitMeaning.total_z_nonzero_at_root
      hom x y fastRoot
  have scan : samePoint totalPoint p := by
    simpa [totalPoint, p, denotePoint, total, origin,
      Cryptopals.SchoofPsi13ScanData.originX,
      Cryptopals.SchoofPsi13ScanData.originY,
      Cryptopals.SchoofPsi13ScanData.originZ] using
      (Cryptopals.SchoofPsi13ScanMeaning.scan_same_point_at_root
        hom x y fastRoot curvePolynomial)
  have eTotal : totalPoint = addHost a image image2 := by
    simpa only [a, ← aEq, image, image2, totalPoint] using
      (Cryptopals.SchoofPsi13SourceAddHost.checked_add_is_host_at_root
        hom x y fastRoot curvePolynomial
        Cryptopals.SchoofPsi13JacobianSource.first
        Cryptopals.SchoofPsi13JacobianSource.second
        total Cryptopals.SchoofPsi13AddFinal.matches_scan totalFinite)
  have groupScan :=
    Cryptopals.SchoofProjectiveTrace13Group.checked_path_implies_group_trace
      a b p image image2 totalPoint twoNonzero
      pOnCurve imageOnCurve image2OnCurve eTotal scan
  simpa [decode, pEq, imageEq, image2Eq, a, b] using groupScan

end Cryptopals.SchoofPsi13GeometricScan
