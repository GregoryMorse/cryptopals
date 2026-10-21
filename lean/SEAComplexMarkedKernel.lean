import SEAComplexIndexedIsogenyFirstIso
import SEAComplexMarkedBasisStabilizer
import SEAComplexTorusAllCyclic

import Mathlib.Tactic

set_option autoImplicit false

/-! Prime-level matrix markings determine actual cyclic kernels, first
in the source complex torus and then in its uniformized elliptic curve.
Equality of these kernels is exactly the Gamma0 transition relation. -/
namespace Cryptopals.SEAComplexMarkedKernel

open scoped MatrixGroups
open SEAComplexLatticeIsogeny
open SEAComplexPeriodPair
open SEAComplexJInvariant
open SEAComplexTorusCyclicFiber
open SEAComplexTorusAllCyclic
open SEAComplexTorusQuotient
open SEAComplexIndexedAddition
open SEAComplexMarkedBasisStabilizer

noncomputable def matrixTorusKernel (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    AddSubgroup (ComplexTorus τ) :=
  ((cosetAllTorusFiberEquiv τ ell prime)
    (⟦A⟧ : EtaCosets ell)).val

theorem matrixTorusKernel_eq_iff_gamma0 (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A B : SL(2, ℤ)) :
    matrixTorusKernel τ ell prime A = matrixTorusKernel τ ell prime B ↔
      A⁻¹ * B ∈ CongruenceSubgroup.Gamma0 ell := by
  constructor
  · intro h
    have hq : (⟦A⟧ : EtaCosets ell) = ⟦B⟧ :=
      (cosetAllTorusFiberEquiv τ ell prime).injective (Subtype.ext h)
    exact QuotientGroup.leftRel_apply.mp (Quotient.exact hq)
  · intro h
    have hq : (⟦A⟧ : EtaCosets ell) = ⟦B⟧ :=
      Quotient.sound (QuotientGroup.leftRel_apply.mpr h)
    exact congrArg
      (fun q : EtaCosets ell => ((cosetAllTorusFiberEquiv τ ell prime) q).val) hq

noncomputable def sourceTorusCurveAddEquiv (τ : UpperHalfPlane) :
    ComplexTorus τ ≃+
      WeierstrassCurve.Affine.Point (sourceCurve τ) :=
  (QuotientAddGroup.quotientAddEquivOfEq (base_lattice_eq τ).symm).trans
    (normalizedTorusAddEquiv τ)

noncomputable def matrixEllipticKernel (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    AddSubgroup (WeierstrassCurve.Affine.Point (sourceCurve τ)) :=
  (matrixTorusKernel τ ell prime A).map
    (sourceTorusCurveAddEquiv τ).toAddMonoidHom

theorem matrixEllipticKernel_eq_iff_gamma0 (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A B : SL(2, ℤ)) :
    matrixEllipticKernel τ ell prime A = matrixEllipticKernel τ ell prime B ↔
      A⁻¹ * B ∈ CongruenceSubgroup.Gamma0 ell := by
  constructor
  · intro h
    have hk : matrixTorusKernel τ ell prime A =
        matrixTorusKernel τ ell prime B := by
      exact (AddEquiv.mapAddSubgroup (sourceTorusCurveAddEquiv τ)).injective h
    exact (matrixTorusKernel_eq_iff_gamma0 τ ell prime A B).mp hk
  · intro h
    have hk := (matrixTorusKernel_eq_iff_gamma0 τ ell prime A B).mpr h
    exact congrArg
      (fun H : AddSubgroup (ComplexTorus τ) =>
        H.map (sourceTorusCurveAddEquiv τ).toAddMonoidHom) hk

theorem matrixEllipticKernel_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    Nat.card (matrixEllipticKernel τ ell prime A) = ell := by
  have e := AddSubgroup.equivMapOfInjective
    (matrixTorusKernel τ ell prime A)
    (sourceTorusCurveAddEquiv τ).toAddMonoidHom
    (sourceTorusCurveAddEquiv τ).injective
  calc
    Nat.card (matrixEllipticKernel τ ell prime A) =
        Nat.card (matrixTorusKernel τ ell prime A) :=
      Nat.card_congr e.symm.toEquiv
    _ = ell :=
      ((cosetAllTorusFiberEquiv τ ell prime)
        (⟦A⟧ : EtaCosets ell)).property

theorem same_elliptic_kernel_eta_value (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (A B : SL(2, ℤ))
    (same : matrixEllipticKernel τ ell prime A =
      matrixEllipticKernel τ ell prime B) :
    SEAEtaFricke.analyticEtaQuotient
      (((A⁻¹ * B) •
        SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter τ ell index :
          UpperHalfPlane) : ℂ) ell (SEAEtaParameters.sourceS ell) =
    SEAEtaFricke.analyticEtaQuotient
      (SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter τ ell index : ℂ)
      ell (SEAEtaParameters.sourceS ell) := by
  exact same_marked_line_eta_value τ ell prime index A B
    ((same_marked_line_iff_gamma0 ell prime A B).mpr
      ((matrixEllipticKernel_eq_iff_gamma0 τ ell prime A B).mp same))

end Cryptopals.SEAComplexMarkedKernel
