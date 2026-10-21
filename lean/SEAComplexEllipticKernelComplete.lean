import SEAComplexMarkedIsogeny

import Mathlib.Tactic

set_option autoImplicit false

/-! The eta cosets exhaust order-ell subgroups of the actual source
complex elliptic curve, not only of its analytic torus model. -/
namespace Cryptopals.SEAComplexEllipticKernelComplete

open scoped MatrixGroups
open SEAComplexLatticeIsogeny
open SEAComplexTorusAllCyclic
open SEAComplexTorusCyclicFiber
open SEAComplexMarkedKernel
open SEAEtaPrimeCosets

abbrev EllipticOrderEllSubgroups (τ : UpperHalfPlane) (ell : ℕ) :=
  {H : AddSubgroup
      (WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve τ)) //
    Nat.card H = ell}

noncomputable def torusEllipticKernelEquiv (τ : UpperHalfPlane)
    (ell : ℕ) : AllOrderEllSubgroups τ ell ≃
      EllipticOrderEllSubgroups τ ell := by
  let e := sourceTorusCurveAddEquiv τ
  let f : AllOrderEllSubgroups τ ell →
      EllipticOrderEllSubgroups τ ell := fun H =>
    ⟨(e.mapAddSubgroup) H.val, by
      calc
        Nat.card ((e.mapAddSubgroup) H.val) = Nat.card H.val :=
          Nat.card_congr
            (H.val.equivMapOfInjective e.toAddMonoidHom e.injective).symm.toEquiv
        _ = ell := H.property⟩
  refine Equiv.ofBijective f ⟨?_, ?_⟩
  · intro H K h
    apply Subtype.ext
    exact (e.mapAddSubgroup).injective (congrArg Subtype.val h)
  · intro K
    let H := (e.mapAddSubgroup).symm K.val
    have hmap : (e.mapAddSubgroup) H = K.val :=
      (e.mapAddSubgroup).apply_symm_apply K.val
    have hcard : Nat.card H = ell := by
      calc
        Nat.card H = Nat.card ((e.mapAddSubgroup) H) :=
          Nat.card_congr
            (H.equivMapOfInjective e.toAddMonoidHom e.injective).toEquiv
        _ = Nat.card K.val := by rw [hmap]
        _ = ell := K.property
    exact ⟨⟨H, hcard⟩, Subtype.ext hmap⟩

noncomputable def cosetEllipticKernelEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    EtaCosets ell ≃ EllipticOrderEllSubgroups τ ell :=
  (cosetAllTorusFiberEquiv τ ell prime).trans
    (torusEllipticKernelEquiv τ ell)

theorem cosetEllipticKernelEquiv_val (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    ((cosetEllipticKernelEquiv τ ell prime)
      (⟦A⟧ : EtaCosets ell)).val = matrixEllipticKernel τ ell prime A := by
  rfl

theorem all_elliptic_kernel_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    Nat.card (EllipticOrderEllSubgroups τ ell) = ell + 1 := by
  calc
    Nat.card (EllipticOrderEllSubgroups τ ell) = Nat.card (EtaCosets ell) :=
      Nat.card_congr (cosetEllipticKernelEquiv τ ell prime).symm
    _ = ell + 1 := SEAEtaPrimeCosets.prime_coset_card ell prime

end Cryptopals.SEAComplexEllipticKernelComplete
