import SEAComplexAllQuotientPeriods
import SEAComplexFrickePeriod
import SEAEtaAnalyticNorm
import Mathlib.Tactic

/-! Every analytic eta conjugate is evaluated at the normalized parameter
of the exact corresponding quotient period lattice. In the exceptional
branch the normalization is Fricke homothety by `-1/τ`.

This is a coordinate/value alignment, not yet a proof that the eta quotient
is a basis-independent invariant of the quotient elliptic curve. -/
namespace Cryptopals.SEAComplexEtaQuotientCoordinates

open SEAComplexLatticeCoordinates
open SEAComplexPeriodPair
open SEAComplexQuotientPeriods
open SEAComplexAllQuotientPeriods
open SEAComplexFrickePeriod

noncomputable def quotientAnalyticParameter (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] : Option (Fin ell) → UpperHalfPlane
  | none => frickeParameter τ ell
  | some r => ordinaryParameter τ ell r

noncomputable def quotientScale (τ : UpperHalfPlane)
    (ell : ℕ) : Option (Fin ell) → ℂ
  | none => -1/(τ : ℂ)
  | some _ => 1

theorem quotient_period_homothety (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) (w : ℂ) :
    w ∈ (quotientPeriodPair τ ell index).lattice.toAddSubgroup ↔
      quotientScale τ ell index * w ∈
        integerLattice (quotientAnalyticParameter τ ell index) := by
  cases index with
  | none => exact SEAComplexFrickePeriod.exceptional_fricke_lattice_iff τ ell w
  | some r =>
      simpa [quotientScale, quotientAnalyticParameter, quotientPeriodPair]
        using congrArg (fun M : AddSubgroup ℂ => w ∈ M)
          (base_lattice_eq (ordinaryParameter τ ell r))

theorem conjugate_eq_quotient_parameter (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) :
    SEAEtaAnalyticNorm.conjugate ell τ index =
      SEAEtaFricke.analyticEtaQuotient
        (quotientAnalyticParameter τ ell index) ell
        (SEAEtaParameters.sourceS ell) := by
  cases index with
  | none => rfl
  | some r => rfl

end Cryptopals.SEAComplexEtaQuotientCoordinates
