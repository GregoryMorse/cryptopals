import SEAThreeEtaKernelChoice
import SEAThreeTateCurve

set_option autoImplicit false

/-! Every noncuspidal eta root on a generic short elliptic source
selects a well-defined cyclic order-three line. -/
namespace Cryptopals.SEAThreeEtaGenericLine

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeEtaKernelChoice
open Cryptopals.SEAThreeGenericAutomorphism

theorem eta_root_tate_parameter_nonzero
    {F : Type*} [Field F]
    (A B h t : F) [elliptic : (shortModel A B).IsElliptic]
    (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (root : (relationFiber (shortModel A B).j).eval h = 0)
    (cube : t ^ 3 = h + 27) : t ≠ 0 := by
  have constant : (729 : F) ≠ 0 := by
    have value : (729 : F) = 3 ^ 6 := by norm_num
    rw [value]
    exact pow_ne_zero 6 three
  have hNonzero := eta_fiber_root_nonzero h
    (shortModel A B).j constant root
  have relation : etaRelation h (shortModel A B).j = 0 := by
    rwa [relation_fiber_eval] at root
  have jFormula := source_of_eta_relation h (shortModel A B).j
    hNonzero relation
  intro zero
  have hMinus : h = -27 := by
    have zeroSum : h + 27 = 0 := by
      simpa [zero] using cube.symm
    linear_combination zeroSum
  apply notZero
  rw [jFormula, hMinus]
  simp [sourceJ]

theorem eta_root_unique_source_line
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B h : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (root : (relationFiber (shortModel A B).j).eval h = 0) :
    ∃ P : (shortModel A B).toAffine.Point,
      addOrderOf P = 3 ∧
      ∀ (t : F) (C : WeierstrassCurve.VariableChange F)
        (_cube : t ^ 3 = h + 27)
        (model : C • Cryptopals.SEAThreeTateCurve.tateCurve t =
          shortModel A B),
        AddSubgroup.zmultiples
          (sourceOrigin (shortModel A B) t C model) =
        AddSubgroup.zmultiples P := by
  have constant : (729 : F) ≠ 0 := by
    have value : (729 : F) = 3 ^ 6 := by norm_num
    rw [value]
    exact pow_ne_zero 6 three
  obtain ⟨t, cube, C, model⟩ :=
    eta_root_matches_source_with_cube (shortModel A B) h
      constant root
  have tNonzero := eta_root_tate_parameter_nonzero
    A B h t three notZero root cube
  refine ⟨sourceOrigin (shortModel A B) t C model,
    sourceOrigin_order_three (shortModel A B) t C model, ?_⟩
  intro t' C' cube' model'
  exact (same_eta_source_line A B t t' tNonzero
    (cube.trans cube'.symm) C C' two three
    notZero not1728 model model').symm

end Cryptopals.SEAThreeEtaGenericLine
