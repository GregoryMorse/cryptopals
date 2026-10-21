import SEAComplexTorusCyclicFiber
import SEAPrimeLineExhaustive
import Mathlib.Tactic

/-! The coset-indexed prime cyclic subgroups exhaust *all* order-`ell`
subgroups of the complex torus's `ell`-torsion. This is an additive-group
classification. It does not identify the analytic eta value of a quotient
elliptic curve. -/
namespace Cryptopals.SEAComplexTorusFiberComplete

open SEAComplexTorusQuotient SEAComplexTorusCyclicFiber
open SEAEtaCosetCyclicSubgroup SEAPrimeLineExhaustive

theorem prime_card_complex_line (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (H : AddSubgroup (complexTorsion τ ell))
    (card : Nat.card H = ell) :
    ∃ q : EtaCosets ell, H = cosetComplexLine τ ell prime q := by
  let e := complexTorsionEquiv τ ell
  let H₀ : AddSubgroup (ZMod ell × ZMod ell) := H.comap e.toAddMonoidHom
  have map_eq : H₀.map e.toAddMonoidHom = H :=
    AddSubgroup.map_comap_eq_self_of_surjective e.surjective H
  have card₀ : Nat.card H₀ = ell := by
    have equivalence := AddSubgroup.equivMapOfInjective H₀
      e.toAddMonoidHom e.injective
    calc
      Nat.card H₀ = Nat.card (H₀.map e.toAddMonoidHom) :=
        Nat.card_congr equivalence.toEquiv
      _ = Nat.card H := by rw [map_eq]
      _ = ell := card
  let G : SEAPrimeCyclicSubgroups.ProjectiveLines (ZMod ell) :=
    ⟨H₀, prime_card_subgroup_is_line ell H₀ card₀⟩
  let q : EtaCosets ell := (cosetLineEquiv ell prime).symm G
  refine ⟨q, ?_⟩
  have q_line : (cosetLineEquiv ell prime q).val = H₀ := by
    simp [q, G]
  calc
    H = H₀.map e.toAddMonoidHom := map_eq.symm
    _ = (cosetLineEquiv ell prime q).val.map e.toAddMonoidHom := by
      rw [q_line]
    _ = cosetComplexLine τ ell prime q := rfl

abbrev OrderEllSubgroups (τ : UpperHalfPlane) (ell : ℕ) :=
  {H : AddSubgroup (complexTorsion τ ell) // Nat.card H = ell}

/-- The eta cosets classify the complete prime-order subgroup fiber of the
complex torus torsion, including every subgroup rather than only the image
subtype used by the preceding bridge. -/
noncomputable def cosetFullFiberEquiv (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    EtaCosets ell ≃ OrderEllSubgroups τ ell :=
  Equiv.ofBijective
    (fun q => (⟨cosetComplexLine τ ell prime q,
      coset_complex_line_card τ ell prime q⟩ : OrderEllSubgroups τ ell))
    ⟨by
      intro q r same
      exact coset_complex_line_injective τ ell prime
        (congrArg Subtype.val same),
     by
      rintro ⟨H, card⟩
      obtain ⟨q, equal⟩ := prime_card_complex_line τ ell prime H card
      exact ⟨q, Subtype.ext equal.symm⟩⟩

theorem full_fiber_card (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Nat.card (OrderEllSubgroups τ ell) = ell+1 := by
  calc
    Nat.card (OrderEllSubgroups τ ell) = Nat.card (EtaCosets ell) :=
      Nat.card_congr (cosetFullFiberEquiv τ ell prime).symm
    _ = ell+1 := SEAEtaPrimeCosets.prime_coset_card ell prime

end Cryptopals.SEAComplexTorusFiberComplete
