import SEAThreeEtaGenericLine
import SEAThreeShortVelu
import SEAThreeKernelTransport

set_option autoImplicit false

/-! Recover the eta parameter from the x-coordinate of the marked
order-three line on a generic short source. -/
namespace Cryptopals.SEAThreeEtaLineEquation

open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeShortVelu
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeEtaKernelChoice
open Cryptopals.SEAThreeKernelTransport
open Cryptopals.SEAThreeEtaGenericLine
open WeierstrassCurve.Affine

theorem tate_change_s
    {F : Type*} [Field F]
    (A B t : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0)
    (model : C • tateCurve t = shortModel A B) :
    C.s = -(t / 2) := by
  have first := congrArg WeierstrassCurve.a₁ model
  simp [WeierstrassCurve.variableChange_a₁,
    tateCurve, shortModel] at first
  field_simp [two]
  linear_combination first

theorem tate_change_r
    {F : Type*} [Field F]
    (A B t : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (model : C • tateCurve t = shortModel A B) :
    C.r = -(t ^ 2 / 12) := by
  have hs := tate_change_s A B t C two model
  have second := congrArg WeierstrassCurve.a₂ model
  simp [WeierstrassCurve.variableChange_a₂,
    tateCurve, shortModel, hs] at second
  have h12 := (small_denominators two three).1
  field_simp [two, h12] at second ⊢
  linear_combination second

theorem tate_source_x_scale
    {F : Type*} [Field F]
    (A B t : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (model : C • tateCurve t = shortModel A B) :
    (C⁻¹).r = (((C.u⁻¹ : Fˣ) : F) ^ 2) * markedX t := by
  have hr := tate_change_r A B t C two three model
  simp [WeierstrassCurve.VariableChange.inv_def,
    markedX, hr]
  ring

theorem tate_source_A_scale
    {F : Type*} [Field F]
    (A B t : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (model : C • tateCurve t = shortModel A B) :
    A = (((C.u⁻¹ : Fˣ) : F) ^ 4) * sourceA t := by
  have c4 := congrArg WeierstrassCurve.c₄ model
  rw [WeierstrassCurve.variableChange_c₄,
    tate_curve_c4, short_c4] at c4
  obtain ⟨_, h48, _⟩ := small_denominators two three
  unfold sourceA
  field_simp [h48]
  linear_combination c4

theorem tate_eta_identity
    {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    (t ^ 3 - 27) * (sourceA t + 3 * markedX t ^ 2) +
      9 * (3 * sourceA t + markedX t ^ 2) = 0 := by
  obtain ⟨h12, h48, _⟩ := small_denominators two three
  unfold sourceA markedX
  field_simp [h12, h48]
  ring

theorem tate_eta_denominator
    {F : Type*} [Field F]
    (t : F) (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0) :
    sourceA t + 3 * markedX t ^ 2 = t / 2 := by
  obtain ⟨h12, h48, _⟩ := small_denominators two three
  unfold sourceA markedX
  field_simp [two, h12, h48]
  ring

theorem source_eta_equation
    {F : Type*} [Field F]
    (A B t h : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (cube : t ^ 3 = h + 27)
    (model : C • tateCurve t = shortModel A B) :
    h * (A + 3 * (C⁻¹).r ^ 2) +
      9 * (3 * A + (C⁻¹).r ^ 2) = 0 := by
  have hA := tate_source_A_scale A B t C two three model
  have hx := tate_source_x_scale A B t C two three model
  have hh : h = t ^ 3 - 27 := by linear_combination -cube
  rw [hA, hx, hh]
  have identity := tate_eta_identity t two three
  linear_combination (((C.u⁻¹ : Fˣ) : F) ^ 4) * identity

theorem source_eta_denominator_nonzero
    {F : Type*} [Field F]
    (A B t : F) (C : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzero : t ≠ 0)
    (model : C • tateCurve t = shortModel A B) :
    A + 3 * (C⁻¹).r ^ 2 ≠ 0 := by
  have hA := tate_source_A_scale A B t C two three model
  have hx := tate_source_x_scale A B t C two three model
  rw [hA, hx]
  have denom := tate_eta_denominator t two three
  have formula :
      (((C.u⁻¹ : Fˣ) : F) ^ 4) * sourceA t +
        3 * ((((C.u⁻¹ : Fˣ) : F) ^ 2) * markedX t) ^ 2 =
      (((C.u⁻¹ : Fˣ) : F) ^ 4) * (t / 2) := by
    calc
      _ = (((C.u⁻¹ : Fˣ) : F) ^ 4) *
          (sourceA t + 3 * markedX t ^ 2) := by ring
      _ = _ := by rw [denom]
  rw [formula]
  exact mul_ne_zero (pow_ne_zero _ (Units.ne_zero _))
    (div_ne_zero nonzero two)

theorem same_source_line_implies_same_eta
    {F : Type*} [Field F] [DecidableEq F]
    (A B t₁ t₂ h₁ h₂ : F)
    (C₁ C₂ : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (nonzero : t₁ ≠ 0)
    (cube₁ : t₁ ^ 3 = h₁ + 27)
    (cube₂ : t₂ ^ 3 = h₂ + 27)
    (model₁ : C₁ • tateCurve t₁ = shortModel A B)
    (model₂ : C₂ • tateCurve t₂ = shortModel A B)
    (sameLine : AddSubgroup.zmultiples
        (sourceOrigin (shortModel A B) t₁ C₁ model₁) =
      AddSubgroup.zmultiples
        (sourceOrigin (shortModel A B) t₂ C₂ model₂)) :
    h₁ = h₂ := by
  let P₁ := sourceOrigin (shortModel A B) t₁ C₁ model₁
  let P₂ := sourceOrigin (shortModel A B) t₂ C₂ model₂
  have order₁ : addOrderOf P₁ = 3 :=
    sourceOrigin_order_three (shortModel A B) t₁ C₁ model₁
  have order₂ : addOrderOf P₂ = 3 :=
    sourceOrigin_order_three (shortModel A B) t₂ C₂ model₂
  have member : P₁ ∈ AddSubgroup.zmultiples P₂ := by
    rw [← sameLine]
    exact ⟨1, by simp [P₁]⟩
  have nonzeroP : P₁ ≠ 0 := by
    intro zeroP
    simp [zeroP] at order₁
  have sameX : P₁.xRep = P₂.xRep := by
    rcases (order_three_zmultiples_members P₂ P₁ order₂).mp member with
      zeroP | same | opposite
    · exact False.elim (nonzeroP zeroP)
    · rw [same]
    · rw [opposite]
      exact Point.xRep_neg P₂
  have sameR : (C₁⁻¹).r = (C₂⁻¹).r := by
    have coordinate := congrArg (fun v : Fin 2 → F => v 0) sameX
    simpa [P₁, P₂, sourceOrigin_xRep] using coordinate
  have equation₁ := source_eta_equation A B t₁ h₁ C₁
    two three cube₁ model₁
  have equation₂ := source_eta_equation A B t₂ h₂ C₂
    two three cube₂ model₂
  rw [← sameR] at equation₂
  have denominator := source_eta_denominator_nonzero
    A B t₁ C₁ two three nonzero model₁
  have difference : (h₁ - h₂) *
      (A + 3 * (C₁⁻¹).r ^ 2) = 0 := by
    linear_combination equation₁ - equation₂
  exact sub_eq_zero.mp
    ((mul_eq_zero.mp difference).resolve_right denominator)

theorem distinct_eta_roots_distinct_lines
    {F : Type*} [Field F] [DecidableEq F]
    (A B h₁ h₂ t₁ t₂ : F)
    [elliptic : (shortModel A B).IsElliptic]
    (C₁ C₂ : WeierstrassCurve.VariableChange F)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (root₁ : (Cryptopals.SEAThreeEtaParameter.relationFiber
      (shortModel A B).j).eval h₁ = 0)
    (cube₁ : t₁ ^ 3 = h₁ + 27)
    (cube₂ : t₂ ^ 3 = h₂ + 27)
    (model₁ : C₁ • tateCurve t₁ = shortModel A B)
    (model₂ : C₂ • tateCurve t₂ = shortModel A B)
    (different : h₁ ≠ h₂) :
    AddSubgroup.zmultiples
        (sourceOrigin (shortModel A B) t₁ C₁ model₁) ≠
      AddSubgroup.zmultiples
        (sourceOrigin (shortModel A B) t₂ C₂ model₂) := by
  intro sameLine
  have nonzero := eta_root_tate_parameter_nonzero
    A B h₁ t₁ three notZero root₁ cube₁
  exact different (same_source_line_implies_same_eta
    A B t₁ t₂ h₁ h₂ C₁ C₂ two three nonzero
    cube₁ cube₂ model₁ model₂ sameLine)

end Cryptopals.SEAThreeEtaLineEquation
