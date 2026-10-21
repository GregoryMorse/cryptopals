import SEAPrimeAllKernelEtaTrace
import SEAPrimeKernelRootSaturation

set_option autoImplicit false

/-! The arbitrary-prime Atkin trace theorem with the eta norm discharged
by distinct, actual kernel roots of the monic specialized fiber. The
individual root and Frobenius laws remain geometric obligations. -/
namespace Cryptopals.SEAPrimeRootCertifiedAtkin

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open SEAPrimeCyclicKernelExhaustive

theorem root_certified_atkin_retains_curve_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (fiber : (ZMod p)[X]) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (ellGreaterTwo : 2 < ell)
    (etaKernel : AddSubgroup
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) → K)
    (mappedMonic : (fiber.map (algebraMap (ZMod p) K)).Monic)
    (mappedDegree : (fiber.map (algebraMap (ZMod p) K)).natDegree ≤ ell + 1)
    (distinct : ∀ H J : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      etaKernel H.1 = etaKernel J.1 → H = J)
    (kernelRoot : ∀ H : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      (fiber.map (algebraMap (ZMod p) K)).IsRoot (etaKernel H.1))
    (kernelFrobenius : ∀ H : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      etaKernel
        (AddSubgroup.map
          ((TauCeti.Isogeny.Hom.ofIsogeny
            (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell).toAddMonoidHom
          H.1) = (etaKernel H.1) ^ Nat.card (ZMod p)) :
    (W.frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell
        (Nat.card (ZMod p) : ZMod ell) order := by
  let coordinates := SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll
  let etaValue : Option (ZMod ell) → K :=
    fun s => etaKernel (SEAPrimeTorsionLineAction.torsionLine ell coordinates s)
  have etaInjective : Function.Injective etaValue := by
    intro s t same
    have kernelEqual := distinct
      (projectiveKernelEquiv ell coordinates s)
      (projectiveKernelEquiv ell coordinates t)
      (by simpa only [etaValue, projectiveKernelEquiv_apply] using same)
    exact (projectiveKernelEquiv ell coordinates).injective kernelEqual
  have normAll := SEAPrimeKernelRootSaturation.kernel_norm_of_distinct_roots
    ell coordinates
    etaKernel (fiber.map (algebraMap (ZMod p) K)) mappedMonic
    mappedDegree distinct kernelRoot
  have normIndexed : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)) := by
    rw [normAll]
    exact SEAPrimeAllKernelEtaNorm.kernelNorm_eq_indexed ell
      coordinates etaKernel
  have step : ∀ s : Option (ZMod ell),
      etaValue
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s) =
        (etaValue s) ^ Nat.card (ZMod p) := by
    intro s
    change etaKernel (SEAPrimeTorsionLineAction.torsionLine ell coordinates
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s)) =
      (etaKernel (SEAPrimeTorsionLineAction.torsionLine ell coordinates s)) ^
        Nat.card (ZMod p)
    rw [← SEAPrimeTorsionLineAction.actual_frobenius_maps_torsionLine
      p ell K W hEll coordinates s]
    simpa only [projectiveKernelEquiv_apply] using
      kernelFrobenius (projectiveKernelEquiv ell coordinates s)
  exact SEAPrimeActualAtkin.checked_injective_eta_retains_curve_trace_of_basis
    p ell K W hEll coordinates fiber direction order orderGreaterOne
    observed proper ellGreaterTwo etaValue etaInjective normIndexed step

end Cryptopals.SEAPrimeRootCertifiedAtkin
