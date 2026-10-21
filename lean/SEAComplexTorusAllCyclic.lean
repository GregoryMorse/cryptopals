import SEAComplexTorusFiberComplete
import Mathlib.Tactic

/-! Every order-`ell` subgroup of the entire complex torus lies in its
`ell`-torsion. The complete coset classification therefore applies without
restricting the ambient subgroup type in advance. -/
namespace Cryptopals.SEAComplexTorusAllCyclic

open SEAComplexLatticeCoordinates SEAComplexTorusQuotient
open SEAComplexTorusCyclicFiber
open SEAComplexTorusFiberComplete

theorem order_ell_subgroup_le_torsion (τ : UpperHalfPlane) (ell : ℕ)
    (H : AddSubgroup (ℂ ⧸ integerLattice τ))
    (card : Nat.card H = ell) : H ≤ complexTorsion τ ell := by
  intro x hx
  have killed : ell • (⟨x, hx⟩ : H) = 0 := by
    rw [← card]
    exact card_nsmul_eq_zero'
  have result := congrArg H.subtype killed
  change ell • x = 0
  simpa using result

/-- The prime cosets account for every order-`ell` subgroup of the entire
complex torus, without a prior torsion-subgroup restriction. -/
theorem order_ell_full_line (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (H : AddSubgroup (ℂ ⧸ integerLattice τ))
    (card : Nat.card H = ell) :
    ∃ q : EtaCosets ell,
      H = (cosetComplexLine τ ell prime q).map
        (complexTorsion τ ell).subtype := by
  let T := complexTorsion τ ell
  let H₀ : AddSubgroup T := H.comap T.subtype
  have le : H ≤ T := order_ell_subgroup_le_torsion τ ell H card
  have range : H ≤ T.subtype.range := by
    simpa only [AddSubgroup.range_subtype] using le
  have map_eq : H₀.map T.subtype = H :=
    AddSubgroup.map_comap_eq_self range
  have card₀ : Nat.card H₀ = ell := by
    have equivalence := AddSubgroup.equivMapOfInjective H₀
      T.subtype T.subtype_injective
    calc
      Nat.card H₀ = Nat.card (H₀.map T.subtype) :=
        Nat.card_congr equivalence.toEquiv
      _ = Nat.card H := by rw [map_eq]
      _ = ell := card
  obtain ⟨q, equal⟩ := prime_card_complex_line τ ell prime H₀ card₀
  refine ⟨q, ?_⟩
  calc
    H = H₀.map T.subtype := map_eq.symm
    _ = (cosetComplexLine τ ell prime q).map T.subtype := by
      rw [equal]

abbrev AllOrderEllSubgroups (τ : UpperHalfPlane) (ell : ℕ) :=
  {H : AddSubgroup (ℂ ⧸ integerLattice τ) // Nat.card H = ell}

noncomputable def cosetAllTorusFiberEquiv (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    EtaCosets ell ≃ AllOrderEllSubgroups τ ell :=
  Equiv.ofBijective
    (fun q => (⟨(cosetComplexLine τ ell prime q).map
      (complexTorsion τ ell).subtype, by
        have equivalence := AddSubgroup.equivMapOfInjective
          (cosetComplexLine τ ell prime q)
          (complexTorsion τ ell).subtype
          (complexTorsion τ ell).subtype_injective
        calc
          Nat.card ((cosetComplexLine τ ell prime q).map
              (complexTorsion τ ell).subtype) =
              Nat.card (cosetComplexLine τ ell prime q) :=
            Nat.card_congr equivalence.symm.toEquiv
          _ = ell := coset_complex_line_card τ ell prime q⟩ :
      AllOrderEllSubgroups τ ell))
    ⟨by
      intro q r same
      apply coset_complex_line_injective τ ell prime
      exact (AddSubgroup.map_injective
        (complexTorsion τ ell).subtype_injective)
        (congrArg Subtype.val same),
     by
      rintro ⟨H, card⟩
      obtain ⟨q, equal⟩ := order_ell_full_line τ ell prime H card
      exact ⟨q, Subtype.ext equal.symm⟩⟩

theorem all_torus_fiber_card (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Nat.card (AllOrderEllSubgroups τ ell) = ell+1 := by
  calc
    Nat.card (AllOrderEllSubgroups τ ell) = Nat.card (EtaCosets ell) :=
      Nat.card_congr (cosetAllTorusFiberEquiv τ ell prime).symm
    _ = ell+1 := SEAEtaPrimeCosets.prime_coset_card ell prime

end Cryptopals.SEAComplexTorusAllCyclic
