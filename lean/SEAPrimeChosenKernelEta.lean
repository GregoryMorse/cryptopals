import SEAPrimeChosenTorsionBasis
import SEAPrimeKernelEta

set_option autoImplicit false

/-! The arbitrary-prime Atkin kernel-eta statement with the required
geometric torsion basis chosen by Lean. Only the modular eta norm,
kernel-equivariant Frobenius law, and checked host orbit remain inputs. -/
namespace Cryptopals.SEAPrimeChosenKernelEta

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open SEAPrimeTorsionLineAction

theorem chosen_kernel_eta_retains_curve_trace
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
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell),
        (X - C (etaKernel
          (torsionLine ell
            (SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll) s))))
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
  exact SEAPrimeKernelEta.kernel_eta_retains_curve_trace
    p ell K W hEll
    (SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll)
    fiber direction order orderGreaterOne observed proper ellGreaterTwo
    etaKernel squarefreeCheck norm kernelFrobenius

end Cryptopals.SEAPrimeChosenKernelEta
