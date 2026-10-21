import SchoofTorsionRing

/-! A certificate checked by the hosts' large-degree quotient reducers:
after subtracting the proposed quotient times the monic modulus, all high
coefficient cells vanish. This uniquely determines the true remainder. -/

namespace Cryptopals.SchoofFastReduction

open Polynomial

theorem remainder_of_high_cells {R : Type*} [CommRing R] [Nontrivial R]
    (psi value quotient : R[X]) (monic : psi.Monic)
    (highCells : ∀ index ≥ psi.natDegree,
      (value - psi * quotient).coeff index = 0) :
    value - psi * quotient = value %ₘ psi := by
  have short : (value - psi * quotient).degree < psi.degree := by
    rw [degree_eq_natDegree monic.ne_zero]
    exact (degree_lt_iff_coeff_zero _ _).2 highCells
  have decomposition :
      (value - psi * quotient) + psi * quotient = value := by ring
  exact (div_modByMonic_unique quotient (value - psi * quotient) monic
    ⟨decomposition, short⟩).2.symm

/-- The executable loop need inspect only the stored coefficient span:
    coefficients beyond the source and product bounds vanish automatically. -/
theorem remainder_of_checked_span {R : Type*} [CommRing R] [Nontrivial R]
    (psi value quotient : R[X]) (length : ℕ) (monic : psi.Monic)
    (sourceBound : value.natDegree < length)
    (productBound : (psi * quotient).natDegree < length)
    (checked : ∀ index, psi.natDegree ≤ index → index < length →
      (value - psi * quotient).coeff index = 0) :
    value - psi * quotient = value %ₘ psi := by
  apply remainder_of_high_cells psi value quotient monic
  intro index high
  by_cases inSpan : index < length
  · exact checked index high inSpan
  · have outside : length ≤ index := by omega
    have sourceZero : value.coeff index = 0 :=
      coeff_eq_zero_of_natDegree_lt (sourceBound.trans_le outside)
    have productZero : (psi * quotient).coeff index = 0 :=
      coeff_eq_zero_of_natDegree_lt (productBound.trans_le outside)
    simp only [coeff_sub, sourceZero, productZero, sub_self]

end Cryptopals.SchoofFastReduction
