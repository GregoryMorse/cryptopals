import SEAComplexMarkedKernel
import SEAComplexAllQuotientPeriods

import Mathlib.Tactic

set_option autoImplicit false

/-! The ordinary eta-coset convention has first-column sign opposite to
the positive-sign quotient period. The negated index makes the matrix
marking equal the exact analytic kernel used by the indexed isogeny. -/
namespace Cryptopals.SEAComplexMarkedKernelIndex

open scoped MatrixGroups
open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexTorusAllCyclic
open SEAComplexTorusCyclicFiber
open SEAComplexMarkedKernel
open SEAEtaPrimeCosets
open SEAEtaCosetCyclicSubgroup

noncomputable def cosetOfAnalyticIndex (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (index : Option (Fin ell)) : EtaCosets ell :=
  (primeCosetEquiv ell prime) (negIndexEquiv ell index)

theorem analyticSubgroup_eq_coset_kernel (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    analyticSubgroup τ ell prime index =
      ((cosetAllTorusFiberEquiv τ ell prime)
        (cosetOfAnalyticIndex ell prime index)).val := by
  have hline : analyticLineEquiv ell prime index =
      cosetLineEquiv ell prime (cosetOfAnalyticIndex ell prime index) := by
    simp only [analyticLineEquiv, indexLineEquiv, cosetOfAnalyticIndex,
      Equiv.trans_apply]
  change ((analyticLineEquiv ell prime index).val.map
      (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
        (SEAComplexTorusQuotient.complexTorsion τ ell).subtype =
    ((cosetLineEquiv ell prime (cosetOfAnalyticIndex ell prime index)).val.map
      (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
        (SEAComplexTorusQuotient.complexTorsion τ ell).subtype
  rw [hline]

noncomputable def analyticIndexOfMatrix (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (A : SL(2, ℤ)) : Option (Fin ell) :=
  (negIndexEquiv ell).symm
    ((primeCosetEquiv ell prime).symm (⟦A⟧ : EtaCosets ell))

theorem matrixTorusKernel_eq_analytic_index (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    matrixTorusKernel τ ell prime A =
      analyticSubgroup τ ell prime (analyticIndexOfMatrix ell prime A) := by
  have hcoset : cosetOfAnalyticIndex ell prime
      (analyticIndexOfMatrix ell prime A) = (⟦A⟧ : EtaCosets ell) := by
    simp [cosetOfAnalyticIndex, analyticIndexOfMatrix]
  rw [analyticSubgroup_eq_coset_kernel, hcoset]
  rfl

end Cryptopals.SEAComplexMarkedKernelIndex
