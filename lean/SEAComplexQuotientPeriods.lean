import SEAComplexPeriodPair
import Mathlib.Tactic

/-! The ordinary analytic argument `(τ+r)/ell` is itself in the upper half
plane. Its Weierstrass period lattice is contained in the corresponding
prime-index superlattice. Equality is the remaining quotient-period step. -/
namespace Cryptopals.SEAComplexQuotientPeriods

open SEAComplexLatticeCoordinates
open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexPeriodPair

noncomputable def ordinaryParameter (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) : UpperHalfPlane :=
  ⟨((τ : ℂ) + (r.val : ℂ)) / (ell : ℂ), by
    have positive : (0 : ℝ) < ell := by
      exact_mod_cast (NeZero.pos ell)
    simpa using div_pos τ.coe_im_pos positive⟩

theorem ordinary_parameter_coe (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) :
    (ordinaryParameter τ ell r : ℂ) =
      ((τ : ℂ) + (r.val : ℂ)) / (ell : ℂ) := rfl

theorem ordinary_period_lattice_le (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (r : Fin ell) :
    (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup ≤
      (analyticSuperlatticeEquiv τ ell prime (some r)).val := by
  intro w hw
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice] at hw
  obtain ⟨m, n, hmn⟩ := hw
  have hbase : (1 : ℂ) ∈ integerLattice τ :=
    ⟨1, 0, by simp⟩
  have hperiod : (1 : ℂ) ∈
      (analyticSuperlatticeEquiv τ ell prime (some r)).val :=
    (analyticSuperlatticeEquiv τ ell prime (some r)).property.1 hbase
  have hgenerator : ((r.val : ℂ) + (τ : ℂ)) / (ell : ℂ) ∈
      (analyticSuperlatticeEquiv τ ell prime (some r)).val :=
    analytic_argument_mem_superlattice τ ell prime r
  have hsum := (analyticSuperlatticeEquiv τ ell prime (some r)).val.add_mem
    ((analyticSuperlatticeEquiv τ ell prime (some r)).val.zsmul_mem hperiod m)
    ((analyticSuperlatticeEquiv τ ell prime (some r)).val.zsmul_mem hgenerator n)
  rw [← hmn]
  simpa [basePeriodPair, ordinaryParameter, zsmul_eq_mul, add_comm] using hsum

end Cryptopals.SEAComplexQuotientPeriods
