import SEAPrimeTorsionLineAction
import SEAPrimeActualAtkin

set_option autoImplicit false

/-! State the remaining arbitrary-prime eta geometry on actual cyclic
subgroups, then derive the coordinate Frobenius law consumed by the
Atkin candidate theorem. The norm and equivariance are still explicit
geometric hypotheses. -/
namespace Cryptopals.SEAPrimeKernelEta

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open SEAPrimeTorsionLineAction

theorem kernel_eta_retains_curve_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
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
        (X - C (etaKernel (torsionLine ell coordinates s))))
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
  let etaValue : Option (ZMod ell) → K :=
    fun s => etaKernel (torsionLine ell coordinates s)
  have step : ∀ s : Option (ZMod ell),
      etaValue
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s) =
        (etaValue s) ^ Nat.card (ZMod p) := by
    intro s
    change etaKernel (torsionLine ell coordinates
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s)) =
      (etaKernel (torsionLine ell coordinates s)) ^ Nat.card (ZMod p)
    rw [← actual_frobenius_maps_torsionLine p ell K W hEll coordinates s]
    exact kernelFrobenius (torsionLine ell coordinates s)
  exact SEAPrimeActualAtkin.checked_eta_retains_curve_trace_of_basis
    p ell K W hEll coordinates fiber direction order orderGreaterOne
    observed proper ellGreaterTwo etaValue squarefreeCheck norm step

end Cryptopals.SEAPrimeKernelEta
