import SEAElkiesSignedScan
import SEAElkiesSignedKernel

set_option autoImplicit false

namespace Cryptopals.SEAElkiesSignedScanKernel

open SEAElkiesSignedScan SEAElkiesCyclicKernel

/-- Full cyclic-kernel checks supply the two mathematical premises of the
exact signed scan: Frobenius preserves that kernel and cannot kill a
nonzero odd-torsion point. -/
theorem checked_kernel_signed_scan_recovers_trace
    (p : Nat) [Fact (Nat.Prime p)]
    (d : Nat) [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (positive : 0 < d) (order : addOrderOf point = 2 * d + 1)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0)
    (kernel : Polynomial (ZMod p))
    (monic : (kernel.map (algebraMap (ZMod p) K)).Monic)
    (degree : (kernel.map (algebraMap (ZMod p) K)).natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval₂ (algebraMap (ZMod p) K)
        (WeierstrassCurve.Affine.Point.xCoord
          (halfPoint point d i)) = 0)
    (compare : Fin d × Bool → Bool)
    (exact : ∀ candidate,
      compare candidate = true ↔
        SchoofFrobeniusPoint.shortCurveFrobenius a b p point =
          signedHalf point d candidate) :
    ∃ candidate : Fin d × Bool,
      compare candidate = true ∧
        (∀ other, compare other = true → other = candidate) ∧
        (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2 * d + 1)) =
          (signedScalar d candidate : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) /
              (signedScalar d candidate : ZMod (2 * d + 1)) := by
  let _ := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
  obtain ⟨scalar, scalarPositive, eigen, _⟩ :=
    SEAElkiesSignedKernel.checked_kernel_has_signed_eigenvalue
      p a b point d positive order kernel monic degree closure
  have member : SchoofFrobeniusPoint.shortCurveFrobenius a b p point ∈
      AddSubgroup.zmultiples point := by
    rw [eigen]
    exact ⟨(scalar.val : Int), by simp only [natCast_zsmul]⟩
  have nonzero : SchoofFrobeniusPoint.shortCurveFrobenius a b p point ≠ 0 := by
    intro zero
    rw [eigen] at zero
    have dividesOrder : addOrderOf point ∣ scalar.val :=
      addOrderOf_dvd_iff_nsmul_eq_zero.mpr zero
    have divides : 2 * d + 1 ∣ scalar.val := by
      simpa only [order] using dividesOrder
    have bound := Nat.le_of_dvd scalarPositive divides
    have upper := scalar.isLt
    omega
  exact exact_signed_scan_recovers_trace p d a b point order distinct
    member nonzero compare exact

end Cryptopals.SEAElkiesSignedScanKernel
