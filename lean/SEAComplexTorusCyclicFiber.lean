import SEAComplexTorusQuotient
import SEAEtaCosetCyclicSubgroup
import Mathlib.Tactic

/-! Prime-level eta cosets index distinct order-`ell` subgroups in the
actual complex torus torsion. The quotient-value formula that makes these
subgroups analytic isogeny kernels remains a separate theorem. -/
namespace Cryptopals.SEAComplexTorusCyclicFiber

open SEAComplexTorusQuotient SEAEtaCosetCyclicSubgroup
open scoped MatrixGroups

abbrev EtaCosets (ell : ℕ) :=
  SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell

noncomputable def cosetComplexLine (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (q : EtaCosets ell) : AddSubgroup (complexTorsion τ ell) :=
  (cosetLineEquiv ell prime q).val.map
    (complexTorsionEquiv τ ell).toAddMonoidHom

theorem coset_complex_line_first_column (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (A : SL(2, ℤ)) :
    cosetComplexLine τ ell prime ⟦A⟧ =
      (SEAPrimeCyclicSubgroups.lineSubgroup
        (A 0 0 : ZMod ell) (A 1 0 : ZMod ell)).map
        (complexTorsionEquiv τ ell).toAddMonoidHom := by
  simp only [cosetComplexLine, coset_line_eq_first_column]

theorem coset_complex_line_card (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (q : EtaCosets ell) : Nat.card (cosetComplexLine τ ell prime q) = ell := by
  have e := AddSubgroup.equivMapOfInjective
    (cosetLineEquiv ell prime q).val
    (complexTorsionEquiv τ ell).toAddMonoidHom
    (complexTorsionEquiv τ ell).injective
  calc
    Nat.card (cosetComplexLine τ ell prime q) =
        Nat.card (cosetLineEquiv ell prime q).val :=
      Nat.card_congr e.symm.toEquiv
    _ = ell := by
      induction q using Quotient.inductionOn with
      | h A => exact coset_line_card ell prime A

theorem coset_complex_line_injective (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Function.Injective (cosetComplexLine τ ell prime) := by
  intro q r same
  have original : (cosetLineEquiv ell prime q).val =
      (cosetLineEquiv ell prime r).val :=
    (AddEquiv.mapAddSubgroup (complexTorsionEquiv τ ell)).injective
      (by simpa only [cosetComplexLine, AddEquiv.coe_mapAddSubgroup] using same)
  exact (cosetLineEquiv ell prime).injective (Subtype.ext original)

def IsCosetLine (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (H : AddSubgroup (complexTorsion τ ell)) : Prop :=
  ∃ q : EtaCosets ell, H = cosetComplexLine τ ell prime q

abbrev CosetLines (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :=
  {H : AddSubgroup (complexTorsion τ ell) // IsCosetLine τ ell prime H}

noncomputable def cosetFiberEquiv (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    EtaCosets ell ≃ CosetLines τ ell prime :=
  Equiv.ofBijective
    (fun q => (⟨cosetComplexLine τ ell prime q, ⟨q, rfl⟩⟩ :
      CosetLines τ ell prime))
    ⟨by
      intro q r same
      exact coset_complex_line_injective τ ell prime
        (congrArg Subtype.val same),
     by
      rintro ⟨H, q, hq⟩
      exact ⟨q, Subtype.ext hq.symm⟩⟩

theorem coset_fiber_card (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Nat.card (CosetLines τ ell prime) = ell+1 := by
  calc
    Nat.card (CosetLines τ ell prime) = Nat.card (EtaCosets ell) :=
      Nat.card_congr (cosetFiberEquiv τ ell prime).symm
    _ = ell+1 := SEAEtaPrimeCosets.prime_coset_card ell prime

theorem coset_fiber_line_card (τ : UpperHalfPlane) (ell : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (H : CosetLines τ ell prime) : Nat.card H.val = ell := by
  obtain ⟨q, hq⟩ := H.property
  rw [hq]
  exact coset_complex_line_card τ ell prime q

end Cryptopals.SEAComplexTorusCyclicFiber
