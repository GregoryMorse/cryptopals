import SchoofProjectiveTrace37Group
import SchoofPsi11HostPath
import SchoofPsi11SourcePointBridge
import SchoofPsi11ScanMeaning
import SchoofFrobeniusPoint
import SchoofFrobeniusMatrix
import SchoofPsi11Converse

/-! Transport the complete Ψ₁₁ source scan to the genuine curve group. -/
namespace Cryptopals.SchoofPsi11GeometricScan

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11JacobianMeaning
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
    (root : ((W.preΨ (11 : ℤ)).map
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
          7 • WeierstrassCurve.Affine.Point.some x y point =
            3 • WeierstrassCurve.Affine.Point.some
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
  have fastRoot := Cryptopals.SchoofPsi11RootBridge.fast_root_of_classical
    hom x root
  have curvePolynomial : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi11PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi11PowerBridge.cubic_denotation]
    simpa only [pow_two] using curve
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let p : Point K := denotePoint hom x y origin
  let p2 : Point K := denotePoint hom x y two
  let p3 : Point K := denotePoint hom x y three
  let p4 : Point K := denotePoint hom x y four
  let p7 : Point K := denotePoint hom x y seven
  let image : Point K := denotePoint hom x y Cryptopals.SchoofPsi11JacobianSource.first
  let imageDouble : Point K := denotePoint hom x y firstDoubled
  let image2 : Point K := denotePoint hom x y Cryptopals.SchoofPsi11JacobianSource.second
  let targetPoint : Point K := denotePoint hom x y target
  let candidatePoint : Point K := denotePoint hom x y candidate
  have pEq : p = ⟨x, y, 1⟩ :=
    Cryptopals.SchoofPsi11SourcePointBridge.origin_at_root hom x y
  have imageEq : image = ⟨x ^ field, y ^ field, 1⟩ :=
    Cryptopals.SchoofPsi11SourcePointBridge.first_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)
  have image2Eq : image2 =
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ :=
    Cryptopals.SchoofPsi11SourcePointBridge.second_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)
  have twoNonzero : (2 : K) ≠ 0 :=
    Cryptopals.SchoofPsi5Published.published_two_nonzero
  have pFinite : p.z ≠ 0 := by simp [pEq]
  have p2Finite : p2.z ≠ 0 :=
    Cryptopals.SchoofPsi11HostPath.two_z_nonzero_at_root
      hom x y fastRoot curvePolynomial
  have p4Finite : p4.z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt
      field hom x y Cryptopals.SchoofPsi11SourceData.fourZ ≠ 0
    exact Cryptopals.SchoofPsi11ScanUnitMeaning.four_z_nonzero_at_root
      hom x y fastRoot
        (Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
          hom x y fastRoot curvePolynomial)
  have imageFinite : image.z ≠ 0 := by simp [imageEq]
  have imageDoubleFinite : imageDouble.z ≠ 0 := by
    change Cryptopals.SchoofIntegerCertificate.integerPairAt
      field hom x y Cryptopals.SchoofPsi11SourceData.firstDoubleZ ≠ 0
    exact Cryptopals.SchoofPsi11ScanUnitMeaning.first_double_z_nonzero_at_root
      hom x y fastRoot
        (Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
          hom x y fastRoot curvePolynomial)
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
  have scan : samePoint targetPoint candidatePoint := by
    simpa [targetPoint, candidatePoint, denotePoint, target, candidate] using
      (Cryptopals.SchoofPsi11ScanMeaning.scan_same_point_at_root
        hom x y fastRoot curvePolynomial)
  have e2 : p2 = doubleHost a p := by
    simpa only [a, ← aEq, p, p2] using
      (Cryptopals.SchoofPsi11HostPath.two_is_host_double
        hom x y fastRoot curvePolynomial)
  have e3 : p3 = addHost a p p2 := by
    simpa only [a, ← aEq, p, p2, p3] using
      (Cryptopals.SchoofPsi11HostPath.three_is_host_add
        hom x y fastRoot curvePolynomial)
  have e4 : p4 = doubleHost a p2 := by
    simpa only [a, ← aEq, p2, p4] using
      (Cryptopals.SchoofPsi11HostPath.four_is_host_double
        hom x y fastRoot curvePolynomial)
  have e7 : p7 = addHost a p3 p4 := by
    simpa only [a, ← aEq, p3, p4, p7] using
      (Cryptopals.SchoofPsi11HostPath.seven_is_host_add
        hom x y fastRoot curvePolynomial)
  have eImageDouble : imageDouble = doubleHost a image := by
    simpa only [a, ← aEq, image, imageDouble] using
      (Cryptopals.SchoofPsi11HostPath.first_double_is_host_double
        hom x y fastRoot curvePolynomial)
  have eTarget : targetPoint = addHost a image2 p7 := by
    simpa only [a, ← aEq, image2, p7, targetPoint] using
      (Cryptopals.SchoofPsi11HostPath.target_is_host_add
        hom x y fastRoot curvePolynomial)
  have eCandidate : candidatePoint = addHost a image imageDouble := by
    simpa only [a, ← aEq, image, imageDouble, candidatePoint] using
      (Cryptopals.SchoofPsi11HostPath.candidate_is_host_add
        hom x y fastRoot curvePolynomial)
  have groupScan :=
    Cryptopals.SchoofProjectiveTrace37Group.checked_path_implies_group_trace
      a b p p2 p3 p4 p7 image imageDouble image2 targetPoint candidatePoint
      twoNonzero pFinite p2Finite p4Finite imageFinite imageDoubleFinite
      pOnCurve imageOnCurve image2OnCurve
      e2 e3 e4 e7 eImageDouble eTarget eCandidate scan
  simpa [decode, pEq, imageEq, image2Eq, a, b] using groupScan

theorem group_scan_on_eleven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Point)
    (killed : 11 • point = 0) :
    let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) (-95051) 11279326 field
    frobenius (frobenius point) + 7 • point =
      3 • frobenius point := by
  let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
    (K := K) (-95051) 11279326 field
  cases point with
  | zero =>
      change frobenius (frobenius 0) + 7 • (0 :
        (shortCurve ((-95051 : ℤ) : K)
          ((11279326 : ℤ) : K)).Point) = 3 • frobenius 0
      simp
  | some x y onCurve =>
      let hom := algebraMap (ZMod field) K
      let a : K := ((-95051 : ℤ) : K)
      let b : K := ((11279326 : ℤ) : K)
      have ha : hom (-95051 : ZMod field) = a := by
        change hom (-95051 : ZMod field) = ((-95051 : ℤ) : K)
        simpa only [Int.cast_neg, Int.cast_ofNat] using
          (map_intCast hom (-95051 : ℤ))
      have hb : hom (11279326 : ZMod field) = b := by
        change hom (11279326 : ZMod field) = ((11279326 : ℤ) : K)
        simpa only [Int.cast_ofNat] using
          (map_intCast hom (11279326 : ℤ))
      have curveMap : W.map hom =
          Cryptopals.SchoofTorsionRing.shortCurve a b := by
        ext <;> simp [W, Cryptopals.SchoofTorsionRing.shortCurve, ha, hb]
      have psiMap : (W.preΨ (11 : ℤ)).map hom =
          (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
            (11 : ℤ) := by
        rw [← WeierstrassCurve.map_preΨ, curveMap]
      have twoNonzero : (2 : K) ≠ 0 :=
        Cryptopals.SchoofPsi5Published.published_two_nonzero
      have classicalRoot :
          ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
            (11 : ℤ)).eval x = 0 := by
        have root :=
          Cryptopals.SchoofPsi11Converse.eleven_torsion_implies_psi11_root
            a b x y onCurve twoNonzero killed
        simpa [Cryptopals.QuadraticTwistCount.shortCurve,
          Cryptopals.SchoofTorsionRing.shortCurve, a, b] using root
      have root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0 := by
        rw [psiMap]
        exact classicalRoot
      have curve : y ^ 2 = x ^ 3 + a * x + b := by
        have h := onCurve.1
        rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
        simpa [Cryptopals.QuadraticTwistCount.shortCurve, a, b] using h
      have curveBase : y ^ 2 = x ^ 3 +
          hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field) := by
        rw [ha, hb]
        exact curve
      obtain ⟨first, second, scan⟩ :=
        geometric_scan_on_classical_root x y onCurve root curveBase
      obtain ⟨firstRaw, firstStep⟩ :=
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
          (-95051) 11279326 field x y onCurve
      have firstEq : frobenius
          (WeierstrassCurve.Affine.Point.some x y onCurve) =
          WeierstrassCurve.Affine.Point.some
            (x ^ field) (y ^ field) first := by
        simpa only [frobenius] using firstStep
      obtain ⟨secondRaw, secondStep⟩ :=
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
          (-95051) 11279326 field (x ^ field) (y ^ field) first
      have secondEq : frobenius
          (frobenius (WeierstrassCurve.Affine.Point.some x y onCurve)) =
          WeierstrassCurve.Affine.Point.some
            (x ^ (field * field)) (y ^ (field * field)) second := by
        rw [firstEq]
        simpa only [frobenius, pow_mul] using secondStep
      dsimp only
      rw [secondEq, firstEq]
      exact scan

theorem published_eleven_torsion_scan
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic] :
    ∀ point : AddSubgroup.torsionBy
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point 11,
      let frobenius :=
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) field (-95051) 11279326 11
      frobenius (frobenius point) + 7 • point =
        3 • frobenius point := by
  intro point
  have killed : 11 • (point :
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point) = 0 :=
    AddSubgroup.torsionBy.nsmul_iff.mp point.property
  have groupScan := group_scan_on_eleven_torsion
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Point) killed
  apply Subtype.ext
  simpa only [Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply,
    AddSubgroup.coe_add, AddSubgroup.coe_nsmul] using groupScan

end Cryptopals.SchoofPsi11GeometricScan
