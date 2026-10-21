import Mathlib.Topology.Instances.AddCircle.Real
import SEAPrimeCyclicSubgroups
import Mathlib.Tactic

/-! The prime torsion of the unit real torus is exactly two copies of
`ZMod ell`. This supplies the topological group underlying the eventual
complex-torus uniformization of an elliptic curve. It does not identify
that torus with a particular Weierstrass curve. -/
namespace Cryptopals.SEAUnitTorusTorsion

def circleTorsion (ell : ℕ) : AddSubgroup UnitAddCircle where
  carrier := {u | ell • u = 0}
  zero_mem' := by simp
  add_mem' := by
    intro a b ha hb
    change ell • (a+b) = 0
    rw [smul_add, ha, hb, add_zero]
  neg_mem' := by
    intro a ha
    change ell • (-a) = 0
    rw [smul_neg, ha, neg_zero]

noncomputable def zmodCircleHom (ell : ℕ) [NeZero ell] :
    ZMod ell →+ circleTorsion ell where
  toFun j := ⟨ZMod.toAddCircle j, by
    change ell • ZMod.toAddCircle j = 0
    rw [← map_nsmul]
    simp⟩
  map_zero' := Subtype.ext (map_zero ZMod.toAddCircle)
  map_add' a b := Subtype.ext (map_add ZMod.toAddCircle a b)

theorem zmod_circle_injective (ell : ℕ) [NeZero ell] :
    Function.Injective (zmodCircleHom ell) := by
  intro a b h
  exact ZMod.toAddCircle_injective ell (congrArg Subtype.val h)

theorem zmod_circle_surjective (ell : ℕ) [NeZero ell] :
    Function.Surjective (zmodCircleHom ell) := by
  rintro ⟨u, hu⟩
  obtain ⟨m, hm, hval⟩ :=
    (AddCircle.nsmul_eq_zero_iff (p := (1 : ℝ)) (NeZero.pos ell)).mp hu
  refine ⟨(m : ZMod ell), ?_⟩
  apply Subtype.ext
  change ZMod.toAddCircle (m : ZMod ell) = u
  rw [ZMod.toAddCircle_natCast]
  simpa only [mul_one] using hval

noncomputable def circleTorsionEquiv (ell : ℕ) [NeZero ell] :
    ZMod ell ≃+ circleTorsion ell :=
  AddEquiv.ofBijective (zmodCircleHom ell)
    ⟨zmod_circle_injective ell, zmod_circle_surjective ell⟩

noncomputable def torusTorsionEquiv (ell : ℕ) [NeZero ell] :
    (ZMod ell × ZMod ell) ≃+
      ((circleTorsion ell) × (circleTorsion ell)) :=
  (circleTorsionEquiv ell).prodCongr (circleTorsionEquiv ell)

noncomputable def torusLine (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (r : Option (ZMod ell)) :
    AddSubgroup ((circleTorsion ell) × (circleTorsion ell)) :=
  (SEAPrimeCyclicSubgroups.lineOfCoordinate r).val.map
    (torusTorsionEquiv ell).toAddMonoidHom

theorem torus_line_card (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (r : Option (ZMod ell)) :
    Nat.card (torusLine ell r) = ell := by
  have equivalent := AddSubgroup.equivMapOfInjective
    (SEAPrimeCyclicSubgroups.lineOfCoordinate r).val
    (torusTorsionEquiv ell).toAddMonoidHom
    (torusTorsionEquiv ell).injective
  calc
    Nat.card (torusLine ell r) =
        Nat.card (SEAPrimeCyclicSubgroups.lineOfCoordinate r).val :=
      Nat.card_congr equivalent.symm.toEquiv
    _ = ell := by
      exact SEAPrimeCyclicSubgroups.prime_line_subgroup_card ell
        (SEAPrimeProjectiveLines.representative r).1
        (SEAPrimeProjectiveLines.representative r).2
        (SEAPrimeProjectiveLines.representative_nonzero r)

theorem torus_line_injective (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] :
    Function.Injective (torusLine ell) := by
  intro r s same
  have original :
      (SEAPrimeCyclicSubgroups.lineOfCoordinate r).val =
        (SEAPrimeCyclicSubgroups.lineOfCoordinate s).val :=
    (AddEquiv.mapAddSubgroup (torusTorsionEquiv ell)).injective
      (by simpa only [torusLine, AddEquiv.coe_mapAddSubgroup] using same)
  exact SEAPrimeCyclicSubgroups.canonical_line_injective original

end Cryptopals.SEAUnitTorusTorsion
