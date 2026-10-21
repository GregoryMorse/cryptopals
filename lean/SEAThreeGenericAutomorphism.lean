import Mathlib.AlgebraicGeometry.EllipticCurve.VariableChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.VariableChange

set_option autoImplicit false

/-! A generic short Weierstrass model has no coordinate-change
automorphisms beyond the sign change. This is the uniqueness input needed
when a level-three eta root is matched with a cyclic kernel. -/
namespace Cryptopals.SEAThreeGenericAutomorphism

def shortModel {F : Type*} [Field F] (A B : F) :
    WeierstrassCurve F := ⟨0, 0, 0, A, B⟩

theorem short_c4 {F : Type*} [Field F] (A B : F) :
    (shortModel A B).c₄ = -48 * A := by
  simp [shortModel, WeierstrassCurve.c₄,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄]
  ring

theorem short_c6 {F : Type*} [Field F] (A B : F) :
    (shortModel A B).c₆ = -864 * B := by
  simp [shortModel, WeierstrassCurve.c₆,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆]
  ring

theorem short_generic_coefficients
    {F : Type*} [Field F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    A ≠ 0 ∧ B ≠ 0 := by
  constructor
  · intro zeroA
    apply notZero
    apply WeierstrassCurve.j_eq_zero
    rw [short_c4, zeroA]
    ring
  · intro zeroB
    apply not1728
    have hc6 : (shortModel A B).c₆ = 0 := by
      rw [short_c6, zeroB]
      ring
    have relation := (shortModel A B).c_relation
    rw [hc6] at relation
    have relation' : 1728 * (shortModel A B).Δ =
        (shortModel A B).c₄ ^ 3 := by simpa using relation
    rw [WeierstrassCurve.j_eq, ← relation']
    have delta : (shortModel A B).Δ ≠ 0 :=
      (WeierstrassCurve.isUnit_Δ (shortModel A B)).ne_zero
    field_simp [delta]

theorem short_fixed_s_zero
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    C.s = 0 := by
  have first := congrArg WeierstrassCurve.a₁ fixed
  simp only [WeierstrassCurve.variableChange_a₁, shortModel,
    zero_add] at first
  have unit : ((C.u⁻¹ : Fˣ) : F) ≠ 0 := Units.ne_zero _
  have product : (2 : F) * C.s = 0 :=
    (mul_eq_zero.mp first).resolve_left unit
  exact (mul_eq_zero.mp product).resolve_left two

theorem short_fixed_r_zero
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    C.r = 0 := by
  have hs := short_fixed_s_zero A B C two fixed
  have second := congrArg WeierstrassCurve.a₂ fixed
  simp [WeierstrassCurve.variableChange_a₂, shortModel, hs] at second
  exact second.resolve_left three

theorem short_fixed_t_zero
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    C.t = 0 := by
  have third := congrArg WeierstrassCurve.a₃ fixed
  simp [WeierstrassCurve.variableChange_a₃, shortModel] at third
  exact third.resolve_left two

theorem short_fixed_u_inv_four
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzeroA : A ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    (((C.u⁻¹ : Fˣ) : F) ^ 4) = 1 := by
  have hs := short_fixed_s_zero A B C two fixed
  have hr := short_fixed_r_zero A B C two three fixed
  have ht := short_fixed_t_zero A B C two fixed
  have fourth := congrArg WeierstrassCurve.a₄ fixed
  simp [WeierstrassCurve.variableChange_a₄, shortModel,
    hs, hr, ht] at fourth
  apply mul_right_cancel₀ nonzeroA
  simpa using fourth

theorem short_fixed_u_inv_six
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzeroB : B ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    (((C.u⁻¹ : Fˣ) : F) ^ 6) = 1 := by
  have hr := short_fixed_r_zero A B C two three fixed
  have ht := short_fixed_t_zero A B C two fixed
  have sixth := congrArg WeierstrassCurve.a₆ fixed
  simp [WeierstrassCurve.variableChange_a₆, shortModel,
    hr, ht] at sixth
  apply mul_right_cancel₀ nonzeroB
  simpa using sixth

theorem short_fixed_u_inv_sq
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzeroA : A ≠ 0) (nonzeroB : B ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    (((C.u⁻¹ : Fˣ) : F) ^ 2) = 1 := by
  have fourth := short_fixed_u_inv_four A B C two three nonzeroA fixed
  have sixth := short_fixed_u_inv_six A B C two three nonzeroB fixed
  calc
    (((C.u⁻¹ : Fˣ) : F) ^ 2) =
        (((C.u⁻¹ : Fˣ) : F) ^ 4) *
          (((C.u⁻¹ : Fˣ) : F) ^ 2) := by rw [fourth]; simp
    _ = (((C.u⁻¹ : Fˣ) : F) ^ 6) := by ring
    _ = 1 := sixth

/-- Every coordinate-change automorphism of a short curve with both
coefficients nonzero is one of the two sign changes. -/
theorem short_fixed_parameters
    {F : Type*} [Field F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzeroA : A ≠ 0) (nonzeroB : B ≠ 0)
    (fixed : C • shortModel A B = shortModel A B) :
    C.r = 0 ∧ C.s = 0 ∧ C.t = 0 ∧
      (C.u = 1 ∨ C.u = -1) := by
  have hr := short_fixed_r_zero A B C two three fixed
  have hs := short_fixed_s_zero A B C two fixed
  have ht := short_fixed_t_zero A B C two fixed
  have huSq := short_fixed_u_inv_sq A B C two three
    nonzeroA nonzeroB fixed
  have hsign : (((C.u⁻¹ : Fˣ) : F) = 1 ∨
      ((C.u⁻¹ : Fˣ) : F) = -1) := sq_eq_one_iff.mp huSq
  refine ⟨hr, hs, ht, ?_⟩
  rcases hsign with positive | negative
  · left
    have inverse : C.u⁻¹ = 1 := Units.ext positive
    have := congrArg Inv.inv inverse
    simpa using this
  · right
    have inverse : C.u⁻¹ = -1 := Units.ext (by simpa using negative)
    have := congrArg Inv.inv inverse
    simpa using this

private theorem xRep_cast
    {F : Type*} [Field F]
    {V V' : WeierstrassCurve F}
    (equal : V = V') (P : V.toAffine.Point) :
    (cast (congrArg (fun W : WeierstrassCurve F =>
      W.toAffine.Point) equal) P).xRep = P.xRep := by
  cases equal
  rfl

private theorem xRep_change_of_square_one
    {F : Type*} [Field F] [DecidableEq F]
    (V : WeierstrassCurve F)
    (C : WeierstrassCurve.VariableChange F)
    (hr : C.r = 0) (huSq : ((C.u : F) ^ 2) = 1)
    (P : (C • V).toAffine.Point) :
    (WeierstrassCurve.Affine.Point.addEquivVariableChange V C P).xRep =
      P.xRep := by
  cases P with
  | zero =>
      change (WeierstrassCurve.Affine.Point.equivVariableChange
        V C 0).xRep = (0 : (C • V).toAffine.Point).xRep
      rw [WeierstrassCurve.Affine.Point.equivVariableChange_zero]
      rfl
  | some x y h =>
      simp [WeierstrassCurve.Affine.Point.coe_addEquivVariableChange,
        hr, huSq]

/-- On a generic short model an automorphism preserves the x-coordinate,
so it fixes each order-three cyclic line. -/
theorem short_fixed_point_eq_or_neg
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzeroA : A ≠ 0) (nonzeroB : B ≠ 0)
    (fixed : C • shortModel A B = shortModel A B)
    (P : (shortModel A B).toAffine.Point) :
    let Q : (C • shortModel A B).toAffine.Point :=
      (congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
        fixed.symm) ▸ P
    WeierstrassCurve.Affine.Point.addEquivVariableChange
      (shortModel A B) C Q = P ∨
    WeierstrassCurve.Affine.Point.addEquivVariableChange
      (shortModel A B) C Q = -P := by
  dsimp only
  apply WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
  obtain ⟨hr, hs, ht, hu⟩ :=
    short_fixed_parameters A B C two three nonzeroA nonzeroB fixed
  have huSq : ((C.u : F) ^ 2) = 1 := by
    rcases hu with positive | negative
    · simp [positive]
    · simp [negative]
  calc
    _ = ((congrArg (fun W : WeierstrassCurve F =>
        W.toAffine.Point) fixed.symm) ▸ P).xRep :=
      xRep_change_of_square_one (shortModel A B) C hr huSq _
    _ = P.xRep := xRep_cast fixed.symm P

theorem zmultiples_neg_eq
    {G : Type*} [AddGroup G] (P : G) :
    AddSubgroup.zmultiples (-P) = AddSubgroup.zmultiples P := by
  apply le_antisymm
  · rintro Q ⟨z, rfl⟩
    refine ⟨-z, ?_⟩
    simp
  · rintro Q ⟨z, rfl⟩
    refine ⟨-z, ?_⟩
    simp

theorem short_fixed_cyclic_line
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzeroA : A ≠ 0) (nonzeroB : B ≠ 0)
    (fixed : C • shortModel A B = shortModel A B)
    (P : (shortModel A B).toAffine.Point) :
    let Q : (C • shortModel A B).toAffine.Point :=
      (congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
        fixed.symm) ▸ P
    AddSubgroup.zmultiples
      (WeierstrassCurve.Affine.Point.addEquivVariableChange
        (shortModel A B) C Q) =
      AddSubgroup.zmultiples P := by
  dsimp only
  rcases short_fixed_point_eq_or_neg A B C two three
      nonzeroA nonzeroB fixed P with same | opposite
  · simp [same]
  · rw [opposite]
    exact zmultiples_neg_eq P

/-- The coefficient hypotheses follow from the actual generic
j-invariant conditions for an elliptic short model. -/
theorem short_generic_cyclic_line
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (fixed : C • shortModel A B = shortModel A B)
    (P : (shortModel A B).toAffine.Point) :
    let Q : (C • shortModel A B).toAffine.Point :=
      (congrArg (fun W : WeierstrassCurve F => W.toAffine.Point)
        fixed.symm) ▸ P
    AddSubgroup.zmultiples
      (WeierstrassCurve.Affine.Point.addEquivVariableChange
        (shortModel A B) C Q) =
      AddSubgroup.zmultiples P := by
  obtain ⟨nonzeroA, nonzeroB⟩ :=
    short_generic_coefficients A B notZero not1728
  exact short_fixed_cyclic_line A B C two three
    nonzeroA nonzeroB fixed P

end Cryptopals.SEAThreeGenericAutomorphism
