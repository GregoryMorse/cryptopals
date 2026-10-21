import SEAComplexWeierstrassTorusScale
import Mathlib.Tactic

set_option autoImplicit false

/-! The exceptional Fricke change on actual elliptic-curve points agrees
with the analytic Weierstrass coordinates of the corresponding period
homothety. The full analytic group law and uniformization are separate. -/
namespace Cryptopals.SEAComplexAnalyticPointCompatibility

open SEAComplexWeierstrassScaling
open SEAComplexPeriodPair
open SEAComplexAllQuotientPeriods
open SEAComplexWeierstrassCurve
open SEAComplexJInvariant
open SEAComplexAllDiscriminant
open SEAComplexFrickePeriod
open SEAComplexFrickePointEquiv
open SEAComplexFrickeAddition
open SEAComplexEtaQuotientCoordinates
open SEAComplexQuotientPeriods
open SEAComplexWeierstrassTorusScale
open WeierstrassCurve.Affine

private theorem point_some_congr (W : WeierstrassCurve.Affine ℂ)
    {x₁ x₂ y₁ y₂ : ℂ}
    (h₁ : W.Nonsingular x₁ y₁) (h₂ : W.Nonsingular x₂ y₂)
    (hx : x₁ = x₂) (hy : y₁ = y₂) :
    WeierstrassCurve.Affine.Point.some x₁ y₁ h₁ =
      WeierstrassCurve.Affine.Point.some x₂ y₂ h₂ := by
  cases hx
  cases hy
  rfl

theorem normalized_equation (α : UpperHalfPlane) (z : ℂ)
    (regular : z ∉ (basePeriodPair α).lattice) :
    WeierstrassCurve.Affine.Equation (sourceCurve α)
      ((basePeriodPair α).weierstrassP z)
      ((basePeriodPair α).derivWeierstrassP z / 2) := by
  rw [WeierstrassCurve.Affine.equation_iff]
  simp only [sourceCurve, zero_mul, add_zero]
  have cubic := (basePeriodPair α).derivWeierstrassP_sq z regular
  linear_combination (1 / 4 : ℂ) * cubic

theorem quotient_equation (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell index).lattice) :
    WeierstrassCurve.Affine.Equation (quotientCurve τ ell index)
      ((quotientPeriodPair τ ell index).weierstrassP z)
      ((quotientPeriodPair τ ell index).derivWeierstrassP z / 2) := by
  rw [WeierstrassCurve.Affine.equation_iff]
  simp only [quotientCurve, zero_mul, add_zero]
  have cubic :=
    (quotientPeriodPair τ ell index).derivWeierstrassP_sq z regular
  linear_combination (1 / 4 : ℂ) * cubic

noncomputable def normalizedPoint (α : UpperHalfPlane) (z : ℂ)
    (regular : z ∉ (basePeriodPair α).lattice) :
    WeierstrassCurve.Affine.Point (sourceCurve α) :=
  .mk (normalized_equation α z regular)

noncomputable def quotientPoint (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell index).lattice) :
    WeierstrassCurve.Affine.Point (quotientCurve τ ell index) := by
  letI := quotientCurve_isElliptic τ ell index
  exact .mk (quotient_equation τ ell index z regular)

theorem fricke_scaled_regular (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell none).lattice) :
    (-1 / (τ : ℂ)) * z ∉
      (basePeriodPair (frickeParameter τ ell)).lattice := by
  intro scaled
  exact regular ((indexed_lattice_homothety τ ell none z).mpr scaled)

/-- Pointwise commutation of the analytic period homothety and the
explicit Fricke elliptic-curve coordinate isomorphism. -/
theorem fricke_analytic_point_commutes (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell none).lattice) :
    frickeForward τ ell (quotientPoint τ ell none z regular) =
      normalizedPoint (frickeParameter τ ell)
        ((-1 / (τ : ℂ)) * z)
        (fricke_scaled_regular τ ell z regular) := by
  simp only [quotientPoint, normalizedPoint, frickeForward,
    WeierstrassCurve.Affine.Point.mk]
  have hx : (τ : ℂ) ^ 2 *
      (quotientPeriodPair τ ell none).weierstrassP z =
      (basePeriodPair (frickeParameter τ ell)).weierstrassP
        ((-1 / (τ : ℂ)) * z) :=
    (fricke_weierstrassP_coordinate τ ell z).symm
  have hy : -(τ : ℂ) ^ 3 *
      ((quotientPeriodPair τ ell none).derivWeierstrassP z / 2) =
      (basePeriodPair (frickeParameter τ ell)).derivWeierstrassP
        ((-1 / (τ : ℂ)) * z) / 2 := by
    rw [fricke_derivWeierstrassP_coordinate]
    ring
  exact point_some_congr _ _ _ hx hy

theorem indexed_scaled_regular (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (index : Option (Fin ell)) (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell index).lattice) :
    quotientScale τ ell index * z ∉
      (basePeriodPair (quotientAnalyticParameter τ ell index)).lattice := by
  intro scaled
  exact regular ((indexed_lattice_homothety τ ell index z).mpr scaled)

/-- The analytic point map commutes with the proved curve-point equivalence
for every ordinary and exceptional quotient index. -/
theorem indexed_analytic_point_commutes (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell index).lattice) :
    indexedPointAddEquiv τ ell index (quotientPoint τ ell index z regular) =
      normalizedPoint (quotientAnalyticParameter τ ell index)
        (quotientScale τ ell index * z)
        (indexed_scaled_regular τ ell index z regular) := by
  cases index with
  | none =>
      change frickeForward τ ell (quotientPoint τ ell none z regular) =
        normalizedPoint (frickeParameter τ ell) ((-1 / (τ : ℂ)) * z)
          (indexed_scaled_regular τ ell none z regular)
      exact fricke_analytic_point_commutes τ ell z regular
  | some r =>
      change quotientPoint τ ell (some r) z regular =
        normalizedPoint (ordinaryParameter τ ell r) (1 * z)
          (indexed_scaled_regular τ ell (some r) z regular)
      simp only [one_mul]
      rfl

theorem normalizedPoint_eq_of_period (α : UpperHalfPlane)
    (z w : ℂ) (period : z - w ∈ (basePeriodPair α).lattice)
    (regularZ : z ∉ (basePeriodPair α).lattice)
    (regularW : w ∉ (basePeriodPair α).lattice) :
    normalizedPoint α z regularZ = normalizedPoint α w regularW := by
  have split : z = w + (z - w) := by ring
  have hp : (basePeriodPair α).weierstrassP z =
      (basePeriodPair α).weierstrassP w := by
    rw [split]
    exact (basePeriodPair α).weierstrassP_add_coe w ⟨z - w, period⟩
  have hd : (basePeriodPair α).derivWeierstrassP z =
      (basePeriodPair α).derivWeierstrassP w := by
    rw [split]
    exact (basePeriodPair α).derivWeierstrassP_add_coe w ⟨z - w, period⟩
  simp only [normalizedPoint, WeierstrassCurve.Affine.Point.mk]
  exact point_some_congr _ _ _ hp (by rw [hd])

/-- The analytic Weierstrass point map on the entire normalized torus.
Lattice classes go to infinity; every other class goes to `(℘, ℘'/2)`. -/
noncomputable def normalizedTorusPoint (α : UpperHalfPlane) :
    (ℂ ⧸ (basePeriodPair α).lattice.toAddSubgroup) →
      WeierstrassCurve.Affine.Point (sourceCurve α) := by
  classical
  exact fun q => Quotient.liftOn q
    (fun z => if h : z ∈ (basePeriodPair α).lattice then .zero
      else normalizedPoint α z h)
    (by
      intro z w same
      have period : z - w ∈ (basePeriodPair α).lattice := by
        change z - w ∈ (basePeriodPair α).lattice.toAddSubgroup
        exact QuotientAddGroup.eq_iff_sub_mem.mp (Quotient.sound same)
      have membership : z ∈ (basePeriodPair α).lattice ↔
          w ∈ (basePeriodPair α).lattice := by
        constructor
        · intro hz
          have split : w = z - (z - w) := by ring
          rw [split]
          exact sub_mem hz period
        · intro hw
          have split : z = w + (z - w) := by ring
          rw [split]
          exact add_mem hw period
      by_cases hz : z ∈ (basePeriodPair α).lattice
      · have hw := membership.mp hz
        simp [hz, hw]
      · have hw : w ∉ (basePeriodPair α).lattice :=
          fun h => hz (membership.mpr h)
        simpa [hz, hw] using
          (normalizedPoint_eq_of_period α z w period hz hw))

theorem normalizedTorusPoint_mk_regular (α : UpperHalfPlane)
    (z : ℂ) (regular : z ∉ (basePeriodPair α).lattice) :
    normalizedTorusPoint α
        (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup z) =
      normalizedPoint α z regular := by
  simp [normalizedTorusPoint, regular]

theorem normalizedTorusPoint_mk_lattice (α : UpperHalfPlane)
    (z : ℂ) (period : z ∈ (basePeriodPair α).lattice) :
    normalizedTorusPoint α
        (QuotientAddGroup.mk' (basePeriodPair α).lattice.toAddSubgroup z) =
      .zero := by
  simp [normalizedTorusPoint, period]

theorem quotientPoint_eq_of_period (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z w : ℂ)
    (period : z - w ∈ (quotientPeriodPair τ ell index).lattice)
    (regularZ : z ∉ (quotientPeriodPair τ ell index).lattice)
    (regularW : w ∉ (quotientPeriodPair τ ell index).lattice) :
    quotientPoint τ ell index z regularZ =
      quotientPoint τ ell index w regularW := by
  have split : z = w + (z - w) := by ring
  have hp : (quotientPeriodPair τ ell index).weierstrassP z =
      (quotientPeriodPair τ ell index).weierstrassP w := by
    rw [split]
    exact (quotientPeriodPair τ ell index).weierstrassP_add_coe
      w ⟨z - w, period⟩
  have hd : (quotientPeriodPair τ ell index).derivWeierstrassP z =
      (quotientPeriodPair τ ell index).derivWeierstrassP w := by
    rw [split]
    exact (quotientPeriodPair τ ell index).derivWeierstrassP_add_coe
      w ⟨z - w, period⟩
  simp only [quotientPoint, WeierstrassCurve.Affine.Point.mk]
  exact point_some_congr _ _ _ hp (by rw [hd])

/-- The analytic Weierstrass point map on the actual indexed quotient
period torus, including the zero class. -/
noncomputable def quotientTorusPoint (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) := by
  classical
  exact fun q => Quotient.liftOn q
    (fun z => if h : z ∈ (quotientPeriodPair τ ell index).lattice then .zero
      else quotientPoint τ ell index z h)
    (by
      intro z w same
      have period : z - w ∈ (quotientPeriodPair τ ell index).lattice := by
        change z - w ∈ (quotientPeriodPair τ ell index).lattice.toAddSubgroup
        exact QuotientAddGroup.eq_iff_sub_mem.mp (Quotient.sound same)
      have membership : z ∈ (quotientPeriodPair τ ell index).lattice ↔
          w ∈ (quotientPeriodPair τ ell index).lattice := by
        constructor
        · intro hz
          have split : w = z - (z - w) := by ring
          rw [split]
          exact sub_mem hz period
        · intro hw
          have split : z = w + (z - w) := by ring
          rw [split]
          exact add_mem hw period
      by_cases hz : z ∈ (quotientPeriodPair τ ell index).lattice
      · have hw := membership.mp hz
        simp [hz, hw]
      · have hw : w ∉ (quotientPeriodPair τ ell index).lattice :=
          fun h => hz (membership.mpr h)
        simpa [hz, hw] using
          (quotientPoint_eq_of_period τ ell index z w period hz hw))

theorem quotientTorusPoint_mk_regular (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : ℂ)
    (regular : z ∉ (quotientPeriodPair τ ell index).lattice) :
    quotientTorusPoint τ ell index
        (QuotientAddGroup.mk' (quotientPeriodPair τ ell index).lattice.toAddSubgroup z) =
      quotientPoint τ ell index z regular := by
  simp [quotientTorusPoint, regular]

theorem quotientTorusPoint_mk_lattice (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) (z : ℂ)
    (period : z ∈ (quotientPeriodPair τ ell index).lattice) :
    quotientTorusPoint τ ell index
        (QuotientAddGroup.mk' (quotientPeriodPair τ ell index).lattice.toAddSubgroup z) =
      .zero := by
  simp [quotientTorusPoint, period]

/-- The analytic torus and curve homotheties form a commuting square on
every quotient class, including infinity and every ordinary/Fricke index. -/
theorem indexed_analytic_torus_point_commutes (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell))
    (q : ℂ ⧸ (quotientPeriodPair τ ell index).lattice.toAddSubgroup) :
    indexedPointAddEquiv τ ell index (quotientTorusPoint τ ell index q) =
      normalizedTorusPoint (quotientAnalyticParameter τ ell index)
        (indexedTorusScaleAddEquiv τ ell index q) := by
  induction q using Quotient.inductionOn with
  | h z =>
      change indexedPointAddEquiv τ ell index
          (quotientTorusPoint τ ell index
            (QuotientAddGroup.mk'
              (quotientPeriodPair τ ell index).lattice.toAddSubgroup z)) =
        normalizedTorusPoint (quotientAnalyticParameter τ ell index)
          (indexedTorusScaleAddEquiv τ ell index
            (QuotientAddGroup.mk'
              (quotientPeriodPair τ ell index).lattice.toAddSubgroup z))
      rw [indexedTorusScaleAddEquiv_mk]
      by_cases hz : z ∈ (quotientPeriodPair τ ell index).lattice
      · have scaled := (indexed_lattice_homothety τ ell index z).mp hz
        rw [quotientTorusPoint_mk_lattice τ ell index z hz,
          normalizedTorusPoint_mk_lattice
            (quotientAnalyticParameter τ ell index)
            (quotientScale τ ell index * z) scaled]
        exact (indexedPointAddEquiv τ ell index).map_zero
      · have scaled := indexed_scaled_regular τ ell index z hz
        rw [quotientTorusPoint_mk_regular τ ell index z hz,
          normalizedTorusPoint_mk_regular
            (quotientAnalyticParameter τ ell index)
            (quotientScale τ ell index * z) scaled]
        exact indexed_analytic_point_commutes τ ell index z hz

end Cryptopals.SEAComplexAnalyticPointCompatibility
