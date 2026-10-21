import SchoofPsi19HostPath
import SchoofPsi19ScanMeaning
import SchoofPsi19SourcePointBridge
import SchoofFrobeniusPoint

namespace Cryptopals.SchoofPsi19GeometricScan
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofPsi19JacobianMeaning

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem geometric_scan_on_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : ((W.preΨ (19 : ℤ)).map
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
          17 • WeierstrassCurve.Affine.Point.some x y point =
          8 • WeierstrassCurve.Affine.Point.some
            (x ^ field) (y ^ field) first := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  have aEq : hom (-95051 : ZMod field) = a := by
    simpa only [a, Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  obtain ⟨first, _⟩ := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
    (-95051) 11279326 field x y point
  obtain ⟨secondRaw, _⟩ := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
    (-95051) 11279326 field (x ^ field) (y ^ field) first
  have second : (shortCurve a b).Nonsingular
      (x ^ (field * field)) (y ^ (field * field)) := by
    simpa only [pow_mul] using secondRaw
  refine ⟨first, second, ?_⟩
  have fastRoot := Cryptopals.SchoofPsi19RootBridge.fast_root_of_classical hom x root
  have curvePolynomial : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi19FastPair.cubic)).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi19PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi19PowerBridge.cubic_denotation]
    simpa only [pow_two] using curve
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne (by decide : (2 : ZMod field) ≠ 0)
    simpa only [map_ofNat, map_zero] using mapped
  let c_origin := affineCertified a b x y point
  have raw_origin : c_origin.raw = denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.origin := by
    change (⟨x, y, 1⟩ : Point K) = _
    exact (Cryptopals.SchoofPsi19SourcePointBridge.origin_at_root hom x y).symm
  have d_origin : decoded c_origin = WeierstrassCurve.Affine.Point.some x y point :=
    decoded_affineCertified a b x y point
  let c_first := affineCertified a b (x ^ field) (y ^ field) first
  have raw_first : c_first.raw = denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.first := by
    change (⟨(x ^ field), (y ^ field), 1⟩ : Point K) = _
    exact (Cryptopals.SchoofPsi19SourcePointBridge.first_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)).symm
  have d_first : decoded c_first = WeierstrassCurve.Affine.Point.some (x ^ field) (y ^ field) first :=
    decoded_affineCertified a b (x ^ field) (y ^ field) first
  let c_second := affineCertified a b (x ^ (field * field)) (y ^ (field * field)) second
  have raw_second : c_second.raw = denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.second := by
    change (⟨(x ^ (field * field)), (y ^ (field * field)), 1⟩ : Point K) = _
    exact (Cryptopals.SchoofPsi19SourcePointBridge.second_at_classical_root
      hom x y root (by simpa only [pow_two] using curve)).symm
  have d_second : decoded c_second = WeierstrassCurve.Affine.Point.some (x ^ (field * field)) (y ^ (field * field)) second :=
    decoded_affineCertified a b (x ^ (field * field)) (y ^ (field * field)) second
  let c_p2 := double twoNonzero c_origin
  have raw_p2 : c_p2.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p2 := by
    change doubleHost a c_origin.raw = _
    rw [raw_origin]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.p2_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_p2 : decoded c_p2 = 2 • (WeierstrassCurve.Affine.Point.some x y point) := by
    rw [show c_p2 = double twoNonzero c_origin by rfl, decoded_double, d_origin]
    all_goals simp only [show 2 = 1 + 1 by decide, add_nsmul, one_nsmul]
  let c_p4 := double twoNonzero c_p2
  have raw_p4 : c_p4.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p4 := by
    change doubleHost a c_p2.raw = _
    rw [raw_p2]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.p4_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_p4 : decoded c_p4 = 4 • (WeierstrassCurve.Affine.Point.some x y point) := by
    rw [show c_p4 = double twoNonzero c_p2 by rfl, decoded_double, d_p2]
    all_goals simp only [show 4 = 2 + 2 by decide, add_nsmul, one_nsmul]
  let c_p8 := double twoNonzero c_p4
  have raw_p8 : c_p8.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p8 := by
    change doubleHost a c_p4.raw = _
    rw [raw_p4]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.p8_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_p8 : decoded c_p8 = 8 • (WeierstrassCurve.Affine.Point.some x y point) := by
    rw [show c_p8 = double twoNonzero c_p4 by rfl, decoded_double, d_p4]
    all_goals simp only [show 8 = 4 + 4 by decide, add_nsmul, one_nsmul]
  let c_p16 := double twoNonzero c_p8
  have raw_p16 : c_p16.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p16 := by
    change doubleHost a c_p8.raw = _
    rw [raw_p8]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.p16_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_p16 : decoded c_p16 = 16 • (WeierstrassCurve.Affine.Point.some x y point) := by
    rw [show c_p16 = double twoNonzero c_p8 by rfl, decoded_double, d_p8]
    all_goals simp only [show 16 = 8 + 8 by decide, add_nsmul, one_nsmul]
  let c_p17 := add twoNonzero c_origin c_p16
  have raw_p17 : c_p17.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.p17 := by
    change addHost a c_origin.raw c_p16.raw = _
    rw [raw_origin, raw_p16]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.p17_is_host_add
        hom x y fastRoot curvePolynomial).symm
  have d_p17 : decoded c_p17 = 17 • (WeierstrassCurve.Affine.Point.some x y point) := by
    rw [show c_p17 = add twoNonzero c_origin c_p16 by rfl, decoded_add, d_origin, d_p16]
    all_goals simp only [show 17 = 1 + 16 by decide, add_nsmul, one_nsmul]
  let c_f2 := double twoNonzero c_first
  have raw_f2 : c_f2.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f2 := by
    change doubleHost a c_first.raw = _
    rw [raw_first]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.f2_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_f2 : decoded c_f2 = 2 • (WeierstrassCurve.Affine.Point.some (x ^ field) (y ^ field) first) := by
    rw [show c_f2 = double twoNonzero c_first by rfl, decoded_double, d_first]
    all_goals simp only [show 2 = 1 + 1 by decide, add_nsmul, one_nsmul]
  let c_f4 := double twoNonzero c_f2
  have raw_f4 : c_f4.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f4 := by
    change doubleHost a c_f2.raw = _
    rw [raw_f2]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.f4_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_f4 : decoded c_f4 = 4 • (WeierstrassCurve.Affine.Point.some (x ^ field) (y ^ field) first) := by
    rw [show c_f4 = double twoNonzero c_f2 by rfl, decoded_double, d_f2]
    all_goals simp only [show 4 = 2 + 2 by decide, add_nsmul, one_nsmul]
  let c_f8 := double twoNonzero c_f4
  have raw_f8 : c_f8.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19ScalarData.f8 := by
    change doubleHost a c_f4.raw = _
    rw [raw_f4]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.f8_is_host_double
        hom x y fastRoot curvePolynomial).symm
  have d_f8 : decoded c_f8 = 8 • (WeierstrassCurve.Affine.Point.some (x ^ field) (y ^ field) first) := by
    rw [show c_f8 = double twoNonzero c_f4 by rfl, decoded_double, d_f4]
    all_goals simp only [show 8 = 4 + 4 by decide, add_nsmul, one_nsmul]
  let c_total := add twoNonzero c_second c_p17
  have raw_total : c_total.raw =
      denotePoint hom x y Cryptopals.SchoofPsi19JacobianSource.total := by
    change addHost a c_second.raw c_p17.raw = _
    rw [raw_second, raw_p17]
    simpa only [aEq] using
      (Cryptopals.SchoofPsi19HostPath.total_is_host_add
        hom x y fastRoot curvePolynomial).symm
  have d_total : decoded c_total = WeierstrassCurve.Affine.Point.some (x ^ (field * field)) (y ^ (field * field)) second + 17 • (WeierstrassCurve.Affine.Point.some x y point) := by
    rw [show c_total = add twoNonzero c_second c_p17 by rfl, decoded_add, d_second, d_p17]

  have equal : decoded c_total = decoded c_f8 := by
    apply (samePoint_iff_decode_eq a b c_total.raw c_f8.raw
      c_total.onCurve c_f8.onCurve).mp
    rw [raw_total, raw_f8]
    exact Cryptopals.SchoofPsi19ScanMeaning.scan_same_point_at_root
      hom x y fastRoot curvePolynomial
  rw [d_total, d_f8] at equal
  exact equal

end Cryptopals.SchoofPsi19GeometricScan
