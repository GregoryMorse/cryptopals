import SEAComplexJInvariant
import Mathlib.AlgebraicGeometry.EllipticCurve.IsomOfJ
import Mathlib.Analysis.Complex.Polynomial.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! The actual indexed quotient cubic is algebraically isomorphic, by a
Weierstrass change of variables, to the standard period-pair cubic at the
very parameter used for its eta conjugate. This is a curve-model statement;
the analytic point map still needs addition and bijectivity. -/
namespace Cryptopals.SEAComplexJModelIsomorphism

open SEAComplexJInvariant
open SEAComplexEtaQuotientCoordinates
open SEAComplexWeierstrassCurve
open SEAComplexQuotientPeriods

theorem ordinary_quotientCurve_eq_sourceCurve
    (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (r : Fin ell) :
    quotientCurve τ ell (some r) =
      sourceCurve (ordinaryParameter τ ell r) := by
  rfl

/-- Equality of algebraic `j` over `ℂ` yields an actual invertible
Weierstrass coordinate change for every ordinary and exceptional target. -/
theorem quotientCurve_exists_standard_variableChange
    (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    ∃ C : WeierstrassCurve.VariableChange ℂ,
      C • quotientCurve τ ell index =
        sourceCurve (quotientAnalyticParameter τ ell index) := by
  apply WeierstrassCurve.exists_variableChange_of_j_eq
  rw [quotientCurve_j_at_eta_parameter,
    sourceCurve_j]

end Cryptopals.SEAComplexJModelIsomorphism
