import SchoofProjectiveTrace17Group
import SchoofPsi17HostPath
import SchoofPsi17SourcePointBridge
import SchoofPsi17ScanMeaning
import SchoofFrobeniusPoint

/-! Transport the checked Psi-17 trace-13 source scan to actual
    elliptic-curve points at every classical division root. -/
namespace Cryptopals.SchoofPsi17GeometricScan

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17JacobianMeaning
open Cryptopals.QuadraticTwistCount

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩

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
    (root : ((W.preΨ (17 : ℤ)).map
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
            (x ^ (field * field)) (y ^ (field * field)) second +
          10 • WeierstrassCurve.Affine.Point.some x y point =
          13 • WeierstrassCurve.Affine.Point.some
            (x ^ field) (y ^ field) first := by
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
  have fastRoot := Cryptopals.SchoofPsi17RootBridge.fast_root_of_classical
    hom x root
  have curvePolynomial : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi17PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi17PowerBridge.cubic_denotation]
    simpa only [pow_two] using curve
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let p : Point K := denotePoint hom x y origin
  let image : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17JacobianSource.first
  let image2 : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17JacobianSource.second
  let two : Point K := denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.two
  let four : Point K := denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.four
  let eight : Point K := denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.eight
  let ten : Point K := denotePoint hom x y Cryptopals.SchoofPsi17ScalarData.ten
  let firstTwo : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17ScalarData.firstTwo
  let firstFour : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17ScalarData.firstFour
  let firstEight : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17ScalarData.firstEight
  let firstFive : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17ScalarData.firstFive
  let firstThirteen : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17ScalarData.firstThirteen
  let total : Point K := denotePoint hom x y
    Cryptopals.SchoofPsi17JacobianSource.total
  have pEq : p = ⟨x, y, 1⟩ :=
    Cryptopals.SchoofPsi17SourcePointBridge.origin_at_root hom x y
  have imageEq : image = ⟨x ^ field, y ^ field, 1⟩ :=
    Cryptopals.SchoofPsi17SourcePointBridge.first_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)
  have image2Eq : image2 =
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ :=
    Cryptopals.SchoofPsi17SourcePointBridge.second_at_classical_root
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
  have scan : samePoint total firstThirteen := by
    change samePoint
      ⟨Cryptopals.SchoofPsi17ScanMeaning.denotePair hom x y
          Cryptopals.SchoofPsi17ScanData.totalX,
        Cryptopals.SchoofPsi17ScanMeaning.denotePair hom x y
          Cryptopals.SchoofPsi17ScanData.totalY,
        Cryptopals.SchoofPsi17ScanMeaning.denotePair hom x y
          Cryptopals.SchoofPsi17ScanData.totalZ⟩
      ⟨Cryptopals.SchoofPsi17ScanMeaning.denotePair hom x y
          Cryptopals.SchoofPsi17ScanData.thirteenX,
        Cryptopals.SchoofPsi17ScanMeaning.denotePair hom x y
          Cryptopals.SchoofPsi17ScanData.thirteenY,
        Cryptopals.SchoofPsi17ScanMeaning.denotePair hom x y
          Cryptopals.SchoofPsi17ScanData.thirteenZ⟩
    exact Cryptopals.SchoofPsi17ScanMeaning.scan_same_point_at_root
      hom x y fastRoot curvePolynomial
  have eTwo : two = doubleHost a p := by
    simpa only [a, ← aEq, two, p] using
      (Cryptopals.SchoofPsi17HostPath.two_is_host_double
        hom x y fastRoot curvePolynomial)
  have eFour : four = doubleHost a two := by
    simpa only [a, ← aEq, four, two] using
      (Cryptopals.SchoofPsi17HostPath.four_is_host_double
        hom x y fastRoot curvePolynomial)
  have eEight : eight = doubleHost a four := by
    simpa only [a, ← aEq, eight, four] using
      (Cryptopals.SchoofPsi17HostPath.eight_is_host_double
        hom x y fastRoot curvePolynomial)
  have eTen : ten = addHost a two eight := by
    simpa only [a, ← aEq, ten, two, eight] using
      (Cryptopals.SchoofPsi17HostPath.ten_is_host_add
        hom x y fastRoot curvePolynomial)
  have eFirstTwo : firstTwo = doubleHost a image := by
    simpa only [a, ← aEq, firstTwo, image] using
      (Cryptopals.SchoofPsi17HostPath.firstTwo_is_host_double
        hom x y fastRoot curvePolynomial)
  have eFirstFour : firstFour = doubleHost a firstTwo := by
    simpa only [a, ← aEq, firstFour, firstTwo] using
      (Cryptopals.SchoofPsi17HostPath.firstFour_is_host_double
        hom x y fastRoot curvePolynomial)
  have eFirstEight : firstEight = doubleHost a firstFour := by
    simpa only [a, ← aEq, firstEight, firstFour] using
      (Cryptopals.SchoofPsi17HostPath.firstEight_is_host_double
        hom x y fastRoot curvePolynomial)
  have eFirstFive : firstFive = addHost a image firstFour := by
    simpa only [a, ← aEq, firstFive, image, firstFour] using
      (Cryptopals.SchoofPsi17HostPath.firstFive_is_host_add
        hom x y fastRoot curvePolynomial)
  have eFirstThirteen : firstThirteen = addHost a firstFive firstEight := by
    simpa only [a, ← aEq, firstThirteen, firstFive, firstEight] using
      (Cryptopals.SchoofPsi17HostPath.firstThirteen_is_host_add
        hom x y fastRoot curvePolynomial)
  have eTotal : total = addHost a image2 ten := by
    simpa only [a, ← aEq, total, image2, ten] using
      (Cryptopals.SchoofPsi17HostPath.total_is_host_add
        hom x y fastRoot curvePolynomial)
  have groupScan :=
    Cryptopals.SchoofProjectiveTrace17Group.checked_path_implies_group_trace
      a b p image image2 two four eight ten
      firstTwo firstFour firstEight firstFive firstThirteen total
      twoNonzero pOnCurve imageOnCurve image2OnCurve
      eTwo eFour eEight eTen eFirstTwo eFirstFour eFirstEight
      eFirstFive eFirstThirteen eTotal scan
  simpa [decode, pEq, imageEq, image2Eq, a, b] using groupScan

end Cryptopals.SchoofPsi17GeometricScan
