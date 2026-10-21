import SEAEtaCosetProjective
import SEAComplexEtaMarkedInvariant
import Mathlib.Tactic

/-! At prime level, two integral determinant-one coordinate matrices have
the same marked torsion direction exactly when their transition matrix is
in `Γ₀(ell)`. The eta value is already invariant under that subgroup. -/
namespace Cryptopals.SEAComplexMarkedBasisStabilizer

open scoped MatrixGroups
open SEAEtaCosetProjective
open SEAEtaPrimeCosets

private theorem fin_zmod_cast_injective (ell : ℕ) [NeZero ell] :
    Function.Injective (fun r : Fin ell => (r : ZMod ell)) := by
  intro r s equal
  have values := congrArg ZMod.val equal
  apply Fin.ext
  simpa only [ZMod.val_natCast_of_lt r.isLt,
    ZMod.val_natCast_of_lt s.isLt] using values

theorem same_marked_line_iff_gamma0 (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (A B : SL(2, ℤ)) :
    firstColumnCoordinate ell A = firstColumnCoordinate ell B ↔
      A⁻¹ * B ∈ CongruenceSubgroup.Gamma0 ell := by
  constructor
  · intro same
    have mapped :
        (((primeCosetEquiv ell prime).symm
          (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)).map
            (fun r : Fin ell => (r : ZMod ell))) =
        (((primeCosetEquiv ell prime).symm
          (⟦B⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)).map
            (fun r : Fin ell => (r : ZMod ell))) := by
      simpa only [coset_coordinate_eq_first_column ell prime A,
        coset_coordinate_eq_first_column ell prime B] using same
    have indexes := (Option.map_injective
      (fin_zmod_cast_injective ell)) mapped
    have cosets := (primeCosetEquiv ell prime).symm.injective indexes
    exact QuotientGroup.leftRel_apply.mp (Quotient.exact cosets)
  · intro member
    have same := coordinate_right_gamma0 ell A (A⁻¹ * B) member
    simpa [mul_assoc] using same.symm

theorem same_marked_line_eta_value (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (A B : SL(2, ℤ))
    (same : firstColumnCoordinate ell A = firstColumnCoordinate ell B) :
    SEAEtaFricke.analyticEtaQuotient
      (((A⁻¹ * B) •
        SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter τ ell index :
          UpperHalfPlane) : ℂ) ell (SEAEtaParameters.sourceS ell) =
    SEAEtaFricke.analyticEtaQuotient
      (SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter τ ell index : ℂ)
      ell (SEAEtaParameters.sourceS ell) := by
  exact SEAComplexEtaMarkedInvariant.quotient_eta_gamma0_invariant
    τ ell index (A⁻¹ * B)
      ((same_marked_line_iff_gamma0 ell prime A B).mp same)

end Cryptopals.SEAComplexMarkedBasisStabilizer
