import SEAThreeEtaLineEquation

set_option autoImplicit false

/-! The generic level-three eta relation defines an injective
assignment from geometric roots to actual cyclic order-three source
subgroups. The four-line surjectivity statement is separate. -/
namespace Cryptopals.SEAThreeEtaLineClassification

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeEtaKernelChoice
open Cryptopals.SEAThreeEtaGenericLine
open Cryptopals.SEAThreeEtaLineEquation

def Represents
    {F : Type*} [Field F] [DecidableEq F]
    (A B h : F) (K : AddSubgroup (shortModel A B).toAffine.Point) : Prop :=
  ∃ t : F, ∃ C : WeierstrassCurve.VariableChange F,
    ∃ _cube : t ^ 3 = h + 27,
      ∃ model : C • tateCurve t = shortModel A B,
        K = AddSubgroup.zmultiples
          (sourceOrigin (shortModel A B) t C model)

theorem represents_has_order_three_generator
    {F : Type*} [Field F] [DecidableEq F]
    (A B h : F) (K : AddSubgroup (shortModel A B).toAffine.Point)
    (represented : Represents A B h K) :
    ∃ P : (shortModel A B).toAffine.Point,
      addOrderOf P = 3 ∧ K = AddSubgroup.zmultiples P := by
  obtain ⟨t, C, cube, model, rfl⟩ := represented
  exact ⟨sourceOrigin (shortModel A B) t C model,
    sourceOrigin_order_three (shortModel A B) t C model, rfl⟩

theorem eta_root_has_unique_line
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B h : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (root : (relationFiber (shortModel A B).j).eval h = 0) :
    ∃! K : AddSubgroup (shortModel A B).toAffine.Point,
      Represents A B h K := by
  have constant : (729 : F) ≠ 0 := by
    have value : (729 : F) = 3 ^ 6 := by norm_num
    rw [value]
    exact pow_ne_zero 6 three
  obtain ⟨t, cube, C, model⟩ :=
    eta_root_matches_source_with_cube (shortModel A B) h constant root
  have nonzero := eta_root_tate_parameter_nonzero
    A B h t three notZero root cube
  let K := AddSubgroup.zmultiples
    (sourceOrigin (shortModel A B) t C model)
  refine ⟨K, ⟨t, C, cube, model, rfl⟩, ?_⟩
  intro L represented
  obtain ⟨t', C', cube', model', hL⟩ := represented
  rw [hL]
  exact (same_eta_source_line A B t t' nonzero
    (cube.trans cube'.symm) C C' two three
    notZero not1728 model model').symm

theorem represents_injective
    {F : Type*} [Field F] [DecidableEq F]
    (A B h₁ h₂ : F)
    [elliptic : (shortModel A B).IsElliptic]
    (K : AddSubgroup (shortModel A B).toAffine.Point)
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (root₁ : (relationFiber (shortModel A B).j).eval h₁ = 0)
    (first : Represents A B h₁ K)
    (second : Represents A B h₂ K) :
    h₁ = h₂ := by
  obtain ⟨t₁, C₁, cube₁, model₁, line₁⟩ := first
  obtain ⟨t₂, C₂, cube₂, model₂, line₂⟩ := second
  have nonzero := eta_root_tate_parameter_nonzero
    A B h₁ t₁ three notZero root₁ cube₁
  have sameLine : AddSubgroup.zmultiples
        (sourceOrigin (shortModel A B) t₁ C₁ model₁) =
      AddSubgroup.zmultiples
        (sourceOrigin (shortModel A B) t₂ C₂ model₂) :=
    line₁.symm.trans line₂
  exact same_source_line_implies_same_eta
    A B t₁ t₂ h₁ h₂ C₁ C₂ two three nonzero
    cube₁ cube₂ model₁ model₂ sameLine

end Cryptopals.SEAThreeEtaLineClassification
