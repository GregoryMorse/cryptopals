import SEAComplexEtaQuotientCoordinates
import SEAEtaSourceModularity
import Mathlib.Tactic

/-! At every normalized quotient parameter, the source eta quotient is
invariant under `Γ₀(ell)` changes of coordinate. Relating all changes of a
marked elliptic isogeny to this subgroup is a separate moduli statement. -/
namespace Cryptopals.SEAComplexEtaMarkedInvariant

open scoped MatrixGroups
open SEAComplexEtaQuotientCoordinates

theorem quotient_eta_gamma0_invariant (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell))
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    SEAEtaFricke.analyticEtaQuotient
      ((A • quotientAnalyticParameter τ ell index : UpperHalfPlane) : ℂ) ell
      (SEAEtaParameters.sourceS ell) =
    SEAEtaFricke.analyticEtaQuotient
      (quotientAnalyticParameter τ ell index : ℂ) ell
      (SEAEtaParameters.sourceS ell) := by
  exact SEAEtaSourceModularity.source_quotient_gamma0 ell
    (NeZero.pos ell) A member (quotientAnalyticParameter τ ell index)

end Cryptopals.SEAComplexEtaMarkedInvariant
