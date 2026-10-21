import SEAComplexOrdinaryPeriodEquality
import SEAComplexExceptionalPeriodEquality
import Mathlib.Tactic

/-! A single period-pair and quotient-torus statement for every prime
cyclic-isogeny index, including the exceptional branch. -/
namespace Cryptopals.SEAComplexAllQuotientPeriods

open SEAComplexLatticeCoordinates
open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexPeriodPair
open SEAComplexQuotientPeriods
open SEAComplexOrdinaryPeriodEquality
open SEAComplexExceptionalPeriodEquality

noncomputable def quotientPeriodPair (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] : Option (Fin ell) → PeriodPair
  | none => exceptionalPeriodPair τ ell
  | some r => basePeriodPair (ordinaryParameter τ ell r)

theorem quotient_period_lattice_eq_superlattice (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (quotientPeriodPair τ ell index).lattice.toAddSubgroup =
      (analyticSuperlatticeEquiv τ ell prime index).val := by
  cases index with
  | none => exact exceptional_period_lattice_eq_superlattice τ ell prime
  | some r => exact ordinary_period_lattice_eq_superlattice τ ell prime r

noncomputable def analyticSubgroup (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    AddSubgroup (ComplexTorus τ) :=
  (((analyticLineEquiv ell prime index).val.map
    (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
    (SEAComplexTorusQuotient.complexTorsion τ ell).subtype)

/-- The quotient of the original complex torus by any prime cyclic
subgroup is additively the complex torus of its exact target period pair. -/
noncomputable def quotientTorusEquivPeriodTorus (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    ((ComplexTorus τ) ⧸ analyticSubgroup τ ell prime index) ≃+
      (ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) :=
  (torusQuotientEquivLatticeQuotient τ (analyticSubgroup τ ell prime index)).trans
    (QuotientAddGroup.quotientAddEquivOfEq (by
      calc
        liftedLattice τ (analyticSubgroup τ ell prime index) =
            (analyticSuperlatticeEquiv τ ell prime index).val := by
          simpa [analyticSubgroup] using
            (analytic_superlattice_is_lift τ ell prime index).symm
        _ = (quotientPeriodPair τ ell index).lattice.toAddSubgroup :=
          (quotient_period_lattice_eq_superlattice τ ell prime index).symm))

end Cryptopals.SEAComplexAllQuotientPeriods
