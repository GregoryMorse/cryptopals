import SEAPrimeProjectiveLines
import Mathlib.Tactic

/-! A projective direction is exactly a one-dimensional additive subgroup
of a two-dimensional prime torsion module. This is the finite linear-algebra
part of the cyclic-isogeny fiber; relating a complex elliptic curve's actual
torsion to this module is a separate geometric theorem. -/
namespace Cryptopals.SEAPrimeCyclicSubgroups

open SEAPrimeProjectiveLines

variable {F : Type*} [Field F]

def lineSet (x y : F) : Set (F × F) :=
  {p | ∃ t : F, p = (t*x, t*y)}

theorem lineSet_add_closed (x y : F) (p q : F × F)
    (hp : p ∈ lineSet x y) (hq : q ∈ lineSet x y) :
    p+q ∈ lineSet x y := by
  obtain ⟨a, rfl⟩ := hp
  obtain ⟨b, rfl⟩ := hq
  refine ⟨a+b, ?_⟩
  simp
  constructor <;> ring

theorem lineSet_neg_closed (x y : F) (p : F × F)
    (hp : p ∈ lineSet x y) : -p ∈ lineSet x y := by
  obtain ⟨a, rfl⟩ := hp
  refine ⟨-a, ?_⟩
  simp

theorem lineSet_zero (x y : F) : (0 : F × F) ∈ lineSet x y := by
  refine ⟨0, ?_⟩
  ext <;> simp

def lineSubgroup (x y : F) : AddSubgroup (F × F) where
  carrier := lineSet x y
  zero_mem' := lineSet_zero x y
  add_mem' := by
    intro p q hp hq
    exact lineSet_add_closed x y p q hp hq
  neg_mem' := by
    intro p hp
    exact lineSet_neg_closed x y p hp

/-- Equal one-dimensional spans are exactly the same projective direction;
the equality is of entire point sets, not just chosen generators. -/
theorem lineSet_eq_iff_sameLine (x y u v : F)
    (first : x ≠ 0 ∨ y ≠ 0) :
    lineSet x y = lineSet u v ↔ SameLine x y u v := by
  constructor
  · intro equal
    have self : (x, y) ∈ lineSet x y := ⟨1, by simp⟩
    rw [equal] at self
    obtain ⟨t, pair⟩ := self
    have hx : x = t*u := congrArg Prod.fst pair
    have hy : y = t*v := congrArg Prod.snd pair
    have nonzero : t ≠ 0 := by
      intro zero
      simp [zero] at hx hy
      rcases first with h | h
      · exact h hx
      · exact h hy
    exact ⟨t, nonzero, hx, hy⟩
  · rintro ⟨t, nonzero, hx, hy⟩
    ext p
    constructor
    · rintro ⟨a, rfl⟩
      refine ⟨a*t, ?_⟩
      simp only [hx, hy]
      ext <;> simp <;> ring
    · rintro ⟨b, rfl⟩
      refine ⟨b/t, ?_⟩
      simp only [hx, hy]
      ext <;> field_simp [nonzero]

theorem lineSubgroup_eq_iff_sameLine (x y u v : F)
    (first : x ≠ 0 ∨ y ≠ 0) :
    lineSubgroup x y = lineSubgroup u v ↔ SameLine x y u v := by
  constructor
  · intro same
    apply (lineSet_eq_iff_sameLine x y u v first).mp
    exact congrArg (fun G : AddSubgroup (F × F) => G.carrier) same
  · intro same
    have sets := (lineSet_eq_iff_sameLine x y u v first).mpr same
    apply SetLike.ext'
    exact sets

theorem canonical_line_injective :
    Function.Injective (fun r : Option F =>
      lineSubgroup (representative r).1 (representative r).2) := by
  intro r s same
  obtain ⟨t, ht, hx, hy⟩ :=
    (lineSubgroup_eq_iff_sameLine _ _ _ _
      (representative_nonzero r)).mp same
  exact representative_unique r s t ht hx hy

def IsProjectiveLine (G : AddSubgroup (F × F)) : Prop :=
  ∃ x y : F, (x ≠ 0 ∨ y ≠ 0) ∧ G = lineSubgroup x y

abbrev ProjectiveLines (F : Type*) [Field F] :=
  {G : AddSubgroup (F × F) // IsProjectiveLine G}

noncomputable def lineOfCoordinate (r : Option F) : ProjectiveLines F :=
  ⟨lineSubgroup (representative r).1 (representative r).2,
    ⟨(representative r).1, (representative r).2,
      representative_nonzero r, rfl⟩⟩

theorem lineOfCoordinate_bijective :
    Function.Bijective (lineOfCoordinate (F := F)) := by
  constructor
  · intro r s same
    exact canonical_line_injective (congrArg Subtype.val same)
  · rintro ⟨G, x, y, nonzero, rfl⟩
    let r := coordinate x y
    refine ⟨r, ?_⟩
    apply Subtype.ext
    change lineSubgroup (representative r).1 (representative r).2 =
      lineSubgroup x y
    symm
    obtain ⟨t, ht, hx, hy⟩ := normalize x y nonzero
    exact (lineSubgroup_eq_iff_sameLine x y _ _ nonzero).mpr
      ⟨t, ht, hx, hy⟩

noncomputable def coordinateLineEquiv : Option F ≃ ProjectiveLines F :=
  Equiv.ofBijective lineOfCoordinate lineOfCoordinate_bijective

theorem prime_projective_line_card (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] :
    Nat.card (ProjectiveLines (ZMod ell)) = ell+1 := by
  rw [← Nat.card_congr (coordinateLineEquiv (F := ZMod ell))]
  simp

theorem scalar_pair_injective (x y : F) (nonzero : x ≠ 0 ∨ y ≠ 0) :
    Function.Injective (fun t : F => (t*x, t*y)) := by
  intro a b same
  rcases nonzero with hx | hy
  · exact (mul_right_cancel₀ hx) (congrArg Prod.fst same)
  · exact (mul_right_cancel₀ hy) (congrArg Prod.snd same)

noncomputable def lineEquiv (x y : F) (nonzero : x ≠ 0 ∨ y ≠ 0) :
    F ≃ {p : F × F // p ∈ lineSet x y} :=
  Equiv.ofBijective
    (fun t : F => (⟨(t*x, t*y), ⟨t, rfl⟩⟩ :
      {p : F × F // p ∈ lineSet x y}))
    (by
      constructor
      · intro a b same
        exact scalar_pair_injective x y nonzero (congrArg Subtype.val same)
      · rintro ⟨p, ⟨t, rfl⟩⟩
        exact ⟨t, rfl⟩)

theorem line_card [Finite F] (x y : F) (nonzero : x ≠ 0 ∨ y ≠ 0) :
    Nat.card {p : F × F // p ∈ lineSet x y} = Nat.card F := by
  exact Nat.card_congr (lineEquiv x y nonzero).symm

theorem prime_line_card (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x y : ZMod ell) (nonzero : x ≠ 0 ∨ y ≠ 0) :
    Nat.card {p : ZMod ell × ZMod ell // p ∈ lineSet x y} = ell := by
  rw [line_card x y nonzero]
  simpa only [Nat.card_eq_fintype_card] using ZMod.card ell

theorem prime_line_subgroup_card (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (x y : ZMod ell)
    (nonzero : x ≠ 0 ∨ y ≠ 0) :
    Nat.card (lineSubgroup x y) = ell := by
  change Nat.card {p : ZMod ell × ZMod ell // p ∈ lineSet x y} = ell
  exact prime_line_card ell x y nonzero

end Cryptopals.SEAPrimeCyclicSubgroups
