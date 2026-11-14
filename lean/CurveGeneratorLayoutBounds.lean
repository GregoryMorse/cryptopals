import SEAEtaNewtonPolynomialInputs

set_option autoImplicit false
set_option Elab.async false

/-! Uniform layout bounds for the actual eta/Newton parameter producers.
The auxiliary upper bound is transported from the generated controller
in the original-input join. No output array or accepted fast path is used. -/
namespace Cryptopals.CurveGeneratorLayoutBounds

open SEAEtaParameters SEAEtaParameterBounds
open SEASeriesReductionWork SEAEtaNewtonLayout

def precisionCap (level verification : Nat) : Nat := level+verification+2
def expandedCap (level verification : Nat) : Nat := level*precisionCap level verification
def stagesCap (level : Nat) : Nat := level+1

theorem scale_bound (ell : Nat) : sourceS ell ≤ 12 := source_s_le_twelve ell

theorem pole_bound (ell level : Nat) (positive : 0 < ell) (within : ell ≤ level) : sourceV ell < level :=
  (v_lt ell positive).trans_le within

theorem precision_bound (ell level verification : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    precision ell verification ≤ precisionCap level verification := by
  have pole := pole_bound ell level positive within
  unfold precision precisionCap
  omega

theorem expanded_bound (ell level verification : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    expanded ell verification ≤ expandedCap level verification :=
  Nat.mul_le_mul within (precision_bound ell level verification positive within)

theorem stages_bound (ell level : Nat) (within : ell ≤ level) : ell+1 ≤ stagesCap level := by
  unfold stagesCap
  omega

theorem rows_bound (ell level : Nat) (within : ell ≤ level) : ell+2 ≤ level+2 := by omega

theorem weight_bound (ell level stage : Nat) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaParameterBounds.weight ell stage+1 ≤ level := by
  have weight := SEAEtaParameterBounds.weight_bound ell stage positive reached
  have pole := pole_bound ell level positive within
  omega

theorem exponent_bound (ell level stage : Nat) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    sourceS ell*stage ≤ 12*stagesCap level :=
  Nat.mul_le_mul (scale_bound ell) (reached.trans (stages_bound ell level within))

theorem stage_product_bound (ell level stage : Nat) (positive : 0 < ell)
    (within : ell ≤ level) (reached : stage ≤ ell+1) :
    stage*sourceV ell ≤ stagesCap level*level :=
  Nat.mul_le_mul (reached.trans (stages_bound ell level within)) (Nat.le_of_lt (pole_bound ell level positive within))

theorem source_index_bound (ell level verification stage index : Nat) (positive : 0 < ell)
    (within : ell ≤ level) (inside : index < precision ell verification) :
    ell*index+(stage*sourceV ell)%ell < expandedCap level verification :=
  (source_index_inside ell verification stage index positive inside).trans_le (expanded_bound ell level verification positive within)

theorem exceptional_index_bound (ell level verification stage index : Nat) (positive : 0 < ell)
    (within : ell ≤ level) (inside : index < precision ell verification)
    (entered : SEAEtaParameterBounds.weight ell stage+stage*sourceV ell ≤ index) :
    0 ≤ (index : Int)-(SEAEtaParameterBounds.weight ell stage : Int)-(stage*sourceV ell : Nat) ∧
      (index : Int)-(SEAEtaParameterBounds.weight ell stage : Int)-(stage*sourceV ell : Nat) =
        ((index-(SEAEtaParameterBounds.weight ell stage+stage*sourceV ell) : Nat) : Int) ∧
      index-(SEAEtaParameterBounds.weight ell stage+stage*sourceV ell) < precisionCap level verification := by
  have exactIndex := exceptional_index ell verification stage index inside entered
  exact ⟨exactIndex.1,exactIndex.2.1,exactIndex.2.2.trans_le (precision_bound ell level verification positive within)⟩

theorem layout_precision (context : Context) (ell level verification : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    (SEAEtaNewtonSourceInputs.config context ell verification).precision ≤ precisionCap level verification :=
  precision_bound ell level verification positive within

theorem layout_stages (context : Context) (ell level verification : Nat) (within : ell ≤ level) :
    (SEAEtaNewtonSourceInputs.config context ell verification).stages ≤ stagesCap level := stages_bound ell level within

theorem target_bound (context : Context) (route : Route) (ell level verification stage : Nat)
    (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    target route (SEAEtaNewtonSourceInputs.config context ell verification) stage ≤ precisionCap level verification :=
  (target_inside route _ stage (SEAEtaNewtonSourceInputs.selected_domain context ell verification positive) reached).trans
    (precision_bound ell level verification positive within)

theorem retained_bound (context : Context) (route : Route) (ell level verification stage term : Nat)
    (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    retained route (SEAEtaNewtonSourceInputs.config context ell verification) stage term ≤ precisionCap level verification :=
  (Nat.sub_le _ _).trans (target_bound context route ell level verification stage positive within reached)

theorem polynomial_layout (context : Context) (ell level verification : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    (SEAEtaNewtonPolynomialInputs.polynomialConfig context ell verification).precision ≤ precisionCap level verification ∧
      (SEAEtaNewtonPolynomialInputs.polynomialConfig context ell verification).stages ≤ stagesCap level :=
  ⟨precision_bound ell level verification positive within,stages_bound ell level within⟩

theorem native_temporaries (ell level verification stage limit : Nat) (three : 3 ≤ ell)
    (within : ell ≤ level) (reached : stage ≤ ell+1) (room : 288 ≤ limit)
    (allocated : expandedCap level verification ≤ limit) :
    sourceS ell*(ell-1) ≤ limit ∧ stage*sourceV ell ≤ limit ∧ sourceS ell*stage ≤ limit ∧
      ell+2 ≤ limit ∧ 3*precision ell verification ≤ limit :=
  SEAEtaParameterBounds.native_temporaries ell verification stage limit three reached room
    ((expanded_bound ell level verification (by omega) within).trans allocated)

end Cryptopals.CurveGeneratorLayoutBounds
