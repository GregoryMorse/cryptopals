import SEAComplexLatticeCoordinates
import SEAUnitTorusTorsion
import Mathlib.Tactic

/-! The complex lattice quotient for an upper-half-plane period `τ` is
additively equivalent to the real two-torus. This is the quotient-level
uniformization needed before identifying elliptic curves and eta values. -/
namespace Cryptopals.SEAComplexTorusQuotient

open SEAComplexLatticeCoordinates
open UpperHalfPlane

def realToTorus : (ℝ × ℝ) →+ (UnitAddCircle × UnitAddCircle) where
  toFun p := ((p.1 : UnitAddCircle), (p.2 : UnitAddCircle))
  map_zero' := rfl
  map_add' _ _ := rfl

theorem real_to_torus_surjective : Function.Surjective realToTorus := by
  rintro ⟨u, v⟩
  induction u using Quotient.inductionOn with
  | h a =>
    induction v using Quotient.inductionOn with
    | h b => exact ⟨(a, b), rfl⟩

theorem real_to_torus_zero_iff (p : ℝ × ℝ) :
    realToTorus p = 0 ↔ ∃ m n : ℤ, p = ((m : ℝ), (n : ℝ)) := by
  constructor
  · intro h
    have h1 : (p.1 : UnitAddCircle) = 0 := congrArg Prod.fst h
    have h2 : (p.2 : UnitAddCircle) = 0 := congrArg Prod.snd h
    obtain ⟨m, hm⟩ := (AddCircle.coe_eq_zero_iff (1 : ℝ)).mp h1
    obtain ⟨n, hn⟩ := (AddCircle.coe_eq_zero_iff (1 : ℝ)).mp h2
    refine ⟨m, n, Prod.ext ?_ ?_⟩
    · simpa using hm.symm
    · simpa using hn.symm
  · rintro ⟨m, n, rfl⟩
    apply Prod.ext
    · exact (AddCircle.coe_eq_zero_iff (1 : ℝ)).mpr ⟨m, by simp⟩
    · exact (AddCircle.coe_eq_zero_iff (1 : ℝ)).mpr ⟨n, by simp⟩

noncomputable def complexToTorus (τ : ℍ) :
    ℂ →+ (UnitAddCircle × UnitAddCircle) :=
  realToTorus.comp (latticeEquiv τ).symm.toAddMonoidHom

theorem complex_to_torus_surjective (τ : ℍ) :
    Function.Surjective (complexToTorus τ) :=
  real_to_torus_surjective.comp (latticeEquiv τ).symm.surjective

theorem complex_to_torus_ker (τ : ℍ) :
    (complexToTorus τ).ker = integerLattice τ := by
  ext w
  let p : ℝ × ℝ := (latticeEquiv τ).symm w
  have hp : latticeMap τ p = w := by
    change (latticeEquiv τ) p = w
    exact (latticeEquiv τ).apply_symm_apply w
  change complexToTorus τ w = 0 ↔ w ∈ integerLattice τ
  change realToTorus p = 0 ↔ w ∈ integerLattice τ
  rw [← hp, real_to_torus_zero_iff, lattice_integer_iff τ p]

noncomputable def complexTorusEquiv (τ : ℍ) :
    (ℂ ⧸ integerLattice τ) ≃+ (UnitAddCircle × UnitAddCircle) :=
  (QuotientAddGroup.quotientAddEquivOfEq (complex_to_torus_ker τ).symm).trans
    (QuotientAddGroup.quotientKerEquivOfSurjective
      (complexToTorus τ) (complex_to_torus_surjective τ))

def complexTorsion (τ : ℍ) (ell : ℕ) :
    AddSubgroup (ℂ ⧸ integerLattice τ) :=
  (nsmulAddMonoidHom (α := ℂ ⧸ integerLattice τ) ell).ker

def torusTorsionFullHom (ell : ℕ) :
    ((SEAUnitTorusTorsion.circleTorsion ell) ×
      (SEAUnitTorusTorsion.circleTorsion ell)) →+
      (UnitAddCircle × UnitAddCircle) where
  toFun t := (t.1.val, t.2.val)
  map_zero' := rfl
  map_add' _ _ := rfl

noncomputable def rawComplexTorsionHom (τ : ℍ) (ell : ℕ) [NeZero ell] :
    (ZMod ell × ZMod ell) →+ (ℂ ⧸ integerLattice τ) :=
  (complexTorusEquiv τ).symm.toAddMonoidHom.comp
    ((torusTorsionFullHom ell).comp
      (SEAUnitTorusTorsion.torusTorsionEquiv ell).toAddMonoidHom)

noncomputable def complexTorsionHom (τ : ℍ) (ell : ℕ) [NeZero ell] :
    (ZMod ell × ZMod ell) →+ complexTorsion τ ell :=
  (rawComplexTorsionHom τ ell).codRestrict (complexTorsion τ ell) (by
    intro p
    let t := SEAUnitTorusTorsion.torusTorsionEquiv ell p
    let full : UnitAddCircle × UnitAddCircle := (t.1.val, t.2.val)
    have hfull : ell • full = 0 := by
      apply Prod.ext
      · exact t.1.property
      · exact t.2.property
    have transported := congrArg (complexTorusEquiv τ).symm hfull
    change ell • (complexTorusEquiv τ).symm full = 0
    simpa only [map_nsmul, map_zero] using transported)

theorem torus_torsion_full_injective (ell : ℕ) :
    Function.Injective (torusTorsionFullHom ell) := by
  intro a b h
  apply Prod.ext
  · exact Subtype.ext (congrArg Prod.fst h)
  · exact Subtype.ext (congrArg Prod.snd h)

theorem complex_torsion_injective (τ : ℍ) (ell : ℕ) [NeZero ell] :
    Function.Injective (complexTorsionHom τ ell) := by
  intro p q h
  have raw : rawComplexTorsionHom τ ell p =
      rawComplexTorsionHom τ ell q := congrArg Subtype.val h
  exact (SEAUnitTorusTorsion.torusTorsionEquiv ell).injective
    ((torus_torsion_full_injective ell)
      ((complexTorusEquiv τ).symm.injective raw))

theorem complex_torsion_surjective (τ : ℍ) (ell : ℕ) [NeZero ell] :
    Function.Surjective (complexTorsionHom τ ell) := by
  intro q
  let full : UnitAddCircle × UnitAddCircle := complexTorusEquiv τ q.val
  have hq : ell • q.val = 0 := q.property
  have hfull : ell • full = 0 := by
    have mapped := congrArg (complexTorusEquiv τ) hq
    simpa only [map_nsmul, map_zero] using mapped
  have h1 : ell • full.1 = 0 := congrArg Prod.fst hfull
  have h2 : ell • full.2 = 0 := congrArg Prod.snd hfull
  let t : (SEAUnitTorusTorsion.circleTorsion ell) ×
      (SEAUnitTorusTorsion.circleTorsion ell) :=
    (⟨full.1, h1⟩, ⟨full.2, h2⟩)
  obtain ⟨p, hp⟩ := (SEAUnitTorusTorsion.torusTorsionEquiv ell).surjective t
  refine ⟨p, ?_⟩
  apply Subtype.ext
  have image : torusTorsionFullHom ell
      (SEAUnitTorusTorsion.torusTorsionEquiv ell p) = full := by
    rw [hp]
    rfl
  change (complexTorusEquiv τ).symm
    (torusTorsionFullHom ell
      (SEAUnitTorusTorsion.torusTorsionEquiv ell p)) = q.val
  rw [image]
  exact (complexTorusEquiv τ).symm_apply_apply q.val

noncomputable def complexTorsionEquiv (τ : ℍ) (ell : ℕ) [NeZero ell] :
    (ZMod ell × ZMod ell) ≃+ complexTorsion τ ell :=
  AddEquiv.ofBijective (complexTorsionHom τ ell)
    ⟨complex_torsion_injective τ ell, complex_torsion_surjective τ ell⟩

end Cryptopals.SEAComplexTorusQuotient
