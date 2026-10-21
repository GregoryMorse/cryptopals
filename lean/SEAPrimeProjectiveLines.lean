import Mathlib.Tactic

/-! Prime-level projective directions are the `ell+1` coordinates used by
the eta-coset calculation. This is the linear-algebraic torsion-fiber
classification; identifying such directions with actual complex elliptic
isogenies remains a separate uniformization theorem. -/
namespace Cryptopals.SEAPrimeProjectiveLines

variable {F : Type*} [Field F]

noncomputable def coordinate (x y : F) : Option F := by
  classical
  exact if y = 0 then none else some (-x / y)

def representative : Option F → F × F
  | none => (1, 0)
  | some r => (r, -1)

theorem coordinate_representative (r : Option F) :
    coordinate (representative r).1 (representative r).2 = r := by
  classical
  cases r with
  | none => simp [coordinate, representative]
  | some r => simp [coordinate, representative]

theorem coordinate_scale (x y t : F) (nonzero : t ≠ 0) :
    coordinate (t*x) (t*y) = coordinate x y := by
  classical
  by_cases zero : y = 0
  · simp [coordinate, zero]
  · have scaled : t*y ≠ 0 := mul_ne_zero nonzero zero
    simp only [coordinate, zero, scaled, ↓reduceIte, Option.some.injEq]
    field_simp [nonzero, zero]

/-- Every nonzero vector is a nonzero scalar multiple of its unique
canonical projective representative. -/
theorem normalize (x y : F) (nonzero : x ≠ 0 ∨ y ≠ 0) :
    ∃ t : F, t ≠ 0 ∧
      x = t * (representative (coordinate x y)).1 ∧
      y = t * (representative (coordinate x y)).2 := by
  classical
  by_cases zero : y = 0
  · have xnz : x ≠ 0 := nonzero.resolve_right (not_not.mpr zero)
    refine ⟨x, xnz, ?_, ?_⟩
    · simp [coordinate, representative, zero]
    · simp [coordinate, representative, zero]
  · refine ⟨-y, neg_ne_zero.mpr zero, ?_, ?_⟩
    · simp only [coordinate, zero, ↓reduceIte, representative]
      field_simp [zero]
    · simp [coordinate, representative, zero]

theorem representative_nonzero (r : Option F) :
    (representative r).1 ≠ 0 ∨ (representative r).2 ≠ 0 := by
  cases r with
  | none => simp [representative]
  | some r => simp [representative]

theorem representative_unique (r s : Option F) (t : F) (nonzero : t ≠ 0)
    (first : (representative r).1 = t * (representative s).1)
    (second : (representative r).2 = t * (representative s).2) :
    r = s := by
  classical
  have same := coordinate_scale (representative s).1 (representative s).2
    t nonzero
  rw [← first, ← second, coordinate_representative,
    coordinate_representative] at same
  exact same

def SameLine (x y u v : F) : Prop :=
  ∃ t : F, t ≠ 0 ∧ x = t*u ∧ y = t*v

/-- A projective coordinate is complete: two nonzero vectors have the same
coordinate exactly when they span the same one-dimensional subspace. -/
theorem same_line_iff_coordinate_eq (x y u v : F)
    (first : x ≠ 0 ∨ y ≠ 0) (second : u ≠ 0 ∨ v ≠ 0) :
    SameLine x y u v ↔ coordinate x y = coordinate u v := by
  constructor
  · rintro ⟨t, nonzero, rfl, rfl⟩
    exact coordinate_scale u v t nonzero
  · intro same
    obtain ⟨a, ha, hx, hy⟩ := normalize x y first
    obtain ⟨b, hb, hu, hv⟩ := normalize u v second
    refine ⟨a/b, div_ne_zero ha hb, ?_, ?_⟩
    · calc
        x = a * (representative (coordinate x y)).1 := hx
        _ = (a/b) * (b * (representative (coordinate u v)).1) := by
          rw [same]
          field_simp [hb]
        _ = (a/b) * u := by rw [← hu]
    · calc
        y = a * (representative (coordinate x y)).2 := hy
        _ = (a/b) * (b * (representative (coordinate u v)).2) := by
          rw [same]
          field_simp [hb]
        _ = (a/b) * v := by rw [← hv]

theorem directions_card (ell : ℕ) [NeZero ell] :
    Fintype.card (Option (ZMod ell)) = ell+1 := by simp

end Cryptopals.SEAPrimeProjectiveLines
