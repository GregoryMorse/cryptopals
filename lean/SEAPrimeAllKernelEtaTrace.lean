import SEAPrimeAllKernelEtaNorm
import SEAPrimeChosenKernelEta

set_option autoImplicit false

/-! The arbitrary-prime Atkin trace criterion with the finite-field
eta norm stated over every actual cyclic order-ell kernel. The basis,
kernel enumeration, Frobenius matrix, and norm reindexing are derived;
the eta norm identity and its kernel equivariance remain geometric
premises to obtain from the specialized modular equation. -/
namespace Cryptopals.SEAPrimeAllKernelEtaTrace

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open SEAPrimeTorsionLineAction

theorem all_kernel_eta_retains_curve_trace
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
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℤ)) → K)
    (squarefreeCheck : EuclideanDomain.gcd fiber (derivative fiber) = 1)
    (normAll : fiber.map (algebraMap (ZMod p) K) =
      SEAPrimeAllKernelEtaNorm.kernelNorm ell
        (SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll)
        etaKernel)
    (kernelFrobenius : ∀ L : AddSubgroup
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℤ)),
      etaKernel
        (AddSubgroup.map
          ((TauCeti.Isogeny.Hom.ofIsogeny
            (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell).toAddMonoidHom
          L) = (etaKernel L) ^ Nat.card (ZMod p)) :
    (W.frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell
        (Nat.card (ZMod p) : ZMod ell) order := by
  have indexedNorm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell),
        (X - C (etaKernel
          (torsionLine ell
            (SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll) s))) := by
    rw [normAll]
    exact SEAPrimeAllKernelEtaNorm.kernelNorm_eq_indexed ell
      (SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll)
      etaKernel
  exact SEAPrimeChosenKernelEta.chosen_kernel_eta_retains_curve_trace
    p ell K W hEll fiber direction order orderGreaterOne observed proper
    ellGreaterTwo etaKernel squarefreeCheck indexedNorm kernelFrobenius

end Cryptopals.SEAPrimeAllKernelEtaTrace
