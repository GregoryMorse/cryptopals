import SEAComplexTorusAllCyclic
import Mathlib.GroupTheory.QuotientGroup.Basic
import Mathlib.Tactic

/-! An additive subgroup of the complex torus corresponds to a superlattice
of its period lattice. The third isomorphism theorem identifies quotienting
the torus by that subgroup with quotienting the complex plane by the lifted
lattice. No analytic eta-value assertion is made here. -/
namespace Cryptopals.SEAComplexLatticeIsogeny

open SEAComplexLatticeCoordinates
open SEAComplexTorusAllCyclic SEAComplexTorusCyclicFiber

abbrev ComplexTorus (τ : UpperHalfPlane) := ℂ ⧸ integerLattice τ

def liftedLattice (τ : UpperHalfPlane) (H : AddSubgroup (ComplexTorus τ)) :
    AddSubgroup ℂ :=
  H.comap (QuotientAddGroup.mk' (integerLattice τ))

theorem period_le_lifted (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    integerLattice τ ≤ liftedLattice τ H := by
  exact QuotientAddGroup.le_comap_mk' (integerLattice τ) H

theorem lifted_image (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    (liftedLattice τ H).map
      (QuotientAddGroup.mk' (integerLattice τ)) = H := by
  exact AddSubgroup.map_comap_eq_self_of_surjective
    (QuotientAddGroup.mk'_surjective (integerLattice τ)) H

def liftedToTorus (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    liftedLattice τ H →+ ComplexTorus τ :=
  (QuotientAddGroup.mk' (integerLattice τ)).comp
    (liftedLattice τ H).subtype

theorem lifted_to_torus_ker (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    (liftedToTorus τ H).ker =
      (integerLattice τ).comap (liftedLattice τ H).subtype := by
  ext x
  change (QuotientAddGroup.mk' (integerLattice τ) x.1 = 0) ↔
    x.1 ∈ integerLattice τ
  rw [← AddMonoidHom.mem_ker, QuotientAddGroup.ker_mk']

theorem lifted_to_torus_range (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    (liftedToTorus τ H).range = H := by
  rw [liftedToTorus, AddMonoidHom.range_comp,
    AddSubgroup.range_subtype]
  exact lifted_image τ H

/-- The index of the period lattice in its lifted superlattice is the
cardinality of the corresponding torus subgroup. -/
theorem lifted_relative_index (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    Nat.card (liftedLattice τ H ⧸
      (integerLattice τ).comap (liftedLattice τ H).subtype) =
        Nat.card H := by
  let φ := liftedToTorus τ H
  calc
    Nat.card (liftedLattice τ H ⧸
        (integerLattice τ).comap (liftedLattice τ H).subtype) =
        Nat.card (liftedLattice τ H ⧸ φ.ker) := by
      rw [lifted_to_torus_ker]
    _ = Nat.card φ.range :=
      Nat.card_congr (QuotientAddGroup.quotientKerEquivRange φ).toEquiv
    _ = Nat.card H := by rw [lifted_to_torus_range]

/-- The quotient by a torus subgroup is additively isomorphic to the quotient
by its lifted superlattice in the complex plane. -/
noncomputable def torusQuotientEquivLatticeQuotient (τ : UpperHalfPlane)
    (H : AddSubgroup (ComplexTorus τ)) :
    (ComplexTorus τ ⧸ H) ≃+ (ℂ ⧸ liftedLattice τ H) :=
  (QuotientAddGroup.quotientAddEquivOfEq (lifted_image τ H).symm).trans
    (QuotientAddGroup.quotientQuotientEquivQuotient
      (integerLattice τ) (liftedLattice τ H) (period_le_lifted τ H))

noncomputable def cosetSuperlattice (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (q : EtaCosets ell) : AddSubgroup ℂ :=
  liftedLattice τ (cosetAllTorusFiberEquiv τ ell prime q).val

theorem coset_superlattice_contains_periods (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (q : EtaCosets ell) :
    integerLattice τ ≤ cosetSuperlattice τ ell prime q :=
  period_le_lifted τ _

theorem coset_superlattice_relative_index (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (q : EtaCosets ell) :
    Nat.card (cosetSuperlattice τ ell prime q ⧸
      (integerLattice τ).comap
        (cosetSuperlattice τ ell prime q).subtype) = ell := by
  exact (lifted_relative_index τ _).trans
    (cosetAllTorusFiberEquiv τ ell prime q).property

noncomputable def cosetQuotientEquivLatticeQuotient (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (q : EtaCosets ell) :
    (ComplexTorus τ ⧸ (cosetAllTorusFiberEquiv τ ell prime q).val) ≃+
      (ℂ ⧸ cosetSuperlattice τ ell prime q) :=
  torusQuotientEquivLatticeQuotient τ _

theorem coset_superlattice_injective (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Function.Injective (cosetSuperlattice τ ell prime) := by
  intro q r equal
  have subgroups := congrArg
    (fun M : AddSubgroup ℂ =>
      M.map (QuotientAddGroup.mk' (integerLattice τ))) equal
  have original : (cosetAllTorusFiberEquiv τ ell prime q).val =
      (cosetAllTorusFiberEquiv τ ell prime r).val := by
    simpa only [cosetSuperlattice, lifted_image] using subgroups
  exact (cosetAllTorusFiberEquiv τ ell prime).injective
    (Subtype.ext original)

theorem coset_superlattice_surjective (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (M : AddSubgroup ℂ) (periods : integerLattice τ ≤ M)
    (index : Nat.card (M ⧸ (integerLattice τ).comap M.subtype) = ell) :
    ∃ q : EtaCosets ell, cosetSuperlattice τ ell prime q = M := by
  let H : AddSubgroup (ComplexTorus τ) :=
    M.map (QuotientAddGroup.mk' (integerLattice τ))
  have lift_eq : liftedLattice τ H = M := by
    change (M.map (QuotientAddGroup.mk' (integerLattice τ))).comap
      (QuotientAddGroup.mk' (integerLattice τ)) = M
    rw [QuotientAddGroup.comap_map_mk', sup_eq_right.mpr periods]
  have card : Nat.card H = ell := by
    have relation := lifted_relative_index τ H
    rw [lift_eq] at relation
    exact relation.symm.trans index
  let q : EtaCosets ell :=
    (cosetAllTorusFiberEquiv τ ell prime).symm ⟨H, card⟩
  refine ⟨q, ?_⟩
  have selected : (cosetAllTorusFiberEquiv τ ell prime q).val = H := by
    simp [q]
  change liftedLattice τ (cosetAllTorusFiberEquiv τ ell prime q).val = M
  rw [selected, lift_eq]

abbrev PrimeSuperlattices (τ : UpperHalfPlane) (ell : ℕ) :=
  {M : AddSubgroup ℂ // integerLattice τ ≤ M ∧
    Nat.card (M ⧸ (integerLattice τ).comap M.subtype) = ell}

noncomputable def cosetPrimeSuperlatticeEquiv (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    EtaCosets ell ≃ PrimeSuperlattices τ ell :=
  Equiv.ofBijective
    (fun q => (⟨cosetSuperlattice τ ell prime q,
      coset_superlattice_contains_periods τ ell prime q,
      coset_superlattice_relative_index τ ell prime q⟩ :
      PrimeSuperlattices τ ell))
    ⟨by
      intro q r equal
      exact coset_superlattice_injective τ ell prime
        (congrArg Subtype.val equal),
     by
      rintro ⟨M, periods, index⟩
      obtain ⟨q, equal⟩ :=
        coset_superlattice_surjective τ ell prime M periods index
      exact ⟨q, Subtype.ext equal⟩⟩

theorem prime_superlattice_card (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Nat.card (PrimeSuperlattices τ ell) = ell+1 := by
  calc
    Nat.card (PrimeSuperlattices τ ell) = Nat.card (EtaCosets ell) :=
      Nat.card_congr (cosetPrimeSuperlatticeEquiv τ ell prime).symm
    _ = ell+1 := SEAEtaPrimeCosets.prime_coset_card ell prime

end Cryptopals.SEAComplexLatticeIsogeny
