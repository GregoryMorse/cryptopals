import SEAPrimeCyclicKernelExhaustive
import SEAPrimeKernelEta

set_option autoImplicit false

/-! Reindex a finite-field eta norm over all actual cyclic order-ell
kernels, rather than assuming the host's `Option (ZMod ell)` product
already covers them. -/
namespace Cryptopals.SEAPrimeAllKernelEtaNorm

open Polynomial SEAPrimeCyclicKernelExhaustive
open SEAPrimeTorsionLineAction

noncomputable def kernelNorm
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    {K : Type*} [Field K] (etaKernel : AddSubgroup G → K) : K[X] :=
  letI : Fintype (OrderEllSubgroups G ell) :=
    orderEllFintype ell coordinates
  ∏ H : OrderEllSubgroups G ell, (X - C (etaKernel H.1))

set_option linter.style.haveILetI false in
theorem kernelNorm_eq_indexed
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    {K : Type*} [Field K] (etaKernel : AddSubgroup G → K) :
    kernelNorm ell coordinates etaKernel =
      ∏ s : Option (ZMod ell),
        (X - C (etaKernel (torsionLine ell coordinates s))) := by
  classical
  unfold kernelNorm
  letI : Fintype (OrderEllSubgroups G ell) :=
    orderEllFintype ell coordinates
  simpa only [projectiveKernelEquiv_apply] using
    (norm_reindex ell coordinates (fun H => etaKernel H.1)).symm

end Cryptopals.SEAPrimeAllKernelEtaNorm
