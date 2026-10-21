import SEAComplexAllWeierstrass
import Mathlib.Tactic

/-! Descend Weierstrass P and its derivative to each actual prime quotient
complex torus. The descended coordinates obey the cubic equation away from
the zero class. Bijectivity and an elliptic-curve group-law identification
remain separate. -/
namespace Cryptopals.SEAComplexWeierstrassDescent

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexAllWeierstrass

private theorem p_eq_of_quotient_eq (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (z w : ℂ)
    (same : QuotientAddGroup.mk'
      (analyticSuperlatticeEquiv τ ell prime index).val z =
        QuotientAddGroup.mk'
          (analyticSuperlatticeEquiv τ ell prime index).val w) :
    (quotientPeriodPair τ ell index).weierstrassP z =
      (quotientPeriodPair τ ell index).weierstrassP w := by
  have period : z-w ∈ (analyticSuperlatticeEquiv τ ell prime index).val :=
    QuotientAddGroup.eq_iff_sub_mem.mp same
  have split : z = w + (z-w) := by abel
  rw [split]
  exact quotient_weierstrassP_periodic τ ell prime index w (z-w) period

private theorem deriv_eq_of_quotient_eq (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (z w : ℂ)
    (same : QuotientAddGroup.mk'
      (analyticSuperlatticeEquiv τ ell prime index).val z =
        QuotientAddGroup.mk'
          (analyticSuperlatticeEquiv τ ell prime index).val w) :
    (quotientPeriodPair τ ell index).derivWeierstrassP z =
      (quotientPeriodPair τ ell index).derivWeierstrassP w := by
  have period : z-w ∈ (analyticSuperlatticeEquiv τ ell prime index).val :=
    QuotientAddGroup.eq_iff_sub_mem.mp same
  have belongs : z-w ∈ (quotientPeriodPair τ ell index).lattice := by
    change z-w ∈ (quotientPeriodPair τ ell index).lattice.toAddSubgroup
    rw [quotient_period_lattice_eq_superlattice τ ell prime index]
    exact period
  have split : z = w + (z-w) := by abel
  rw [split]
  exact (quotientPeriodPair τ ell index).derivWeierstrassP_add_coe
    w ⟨z-w, belongs⟩

noncomputable def quotientP (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) → ℂ :=
  fun q => Quotient.liftOn q
    (fun z => (quotientPeriodPair τ ell index).weierstrassP z)
    (by intro z w same
        exact p_eq_of_quotient_eq τ ell prime index z w (Quotient.sound same))

noncomputable def quotientPDerivative (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) → ℂ :=
  fun q => Quotient.liftOn q
    (fun z => (quotientPeriodPair τ ell index).derivWeierstrassP z)
    (by intro z w same
        exact deriv_eq_of_quotient_eq τ ell prime index z w (Quotient.sound same))

theorem quotientP_mk (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) (z : ℂ) :
    quotientP τ ell prime index
      (QuotientAddGroup.mk' (analyticSuperlatticeEquiv τ ell prime index).val z) =
        (quotientPeriodPair τ ell index).weierstrassP z := rfl

theorem quotientPDerivative_mk (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) (z : ℂ) :
    quotientPDerivative τ ell prime index
      (QuotientAddGroup.mk' (analyticSuperlatticeEquiv τ ell prime index).val z) =
        (quotientPeriodPair τ ell index).derivWeierstrassP z := rfl

theorem quotient_curve_equation_of_ne_zero (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val)
    (regular : q ≠ 0) :
    quotientPDerivative τ ell prime index q ^ 2 =
      4 * quotientP τ ell prime index q ^ 3 -
      (quotientPeriodPair τ ell index).g₂ *
        quotientP τ ell prime index q -
      (quotientPeriodPair τ ell index).g₃ := by
  induction q using Quotient.inductionOn with
  | h z =>
      have outside : z ∉ (analyticSuperlatticeEquiv τ ell prime index).val := by
        intro period
        have kernel : z ∈
            (QuotientAddGroup.mk'
              (analyticSuperlatticeEquiv τ ell prime index).val).ker := by
          rw [QuotientAddGroup.ker_mk']
          exact period
        exact regular (AddMonoidHom.mem_ker.mp kernel)
      simpa [quotientP, quotientPDerivative] using
        (quotient_weierstrass_curve_equation
          τ ell prime index z outside)

end Cryptopals.SEAComplexWeierstrassDescent
