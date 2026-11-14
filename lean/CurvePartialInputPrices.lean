import SEAElkiesPartialWork
import SEATangentPartialWork

set_option autoImplicit false
set_option Elab.async false

/-! Original-input comparisons for the complete scalar partial-derivative
price. All falling-factor, coordinate-power and accumulation operands are
priced before the source reduction. Derivative orders remain arbitrary;
empty/skipped monomials do not supply a successful-evaluation premise. -/
namespace Cryptopals.CurvePartialInputPrices

theorem field_power_mono (p input exponent inputCap exponentCap : Nat) (height : input ≤ inputCap) (length : exponent ≤ exponentCap) :
    SEAFieldPowerWork.budget p input exponent ≤ SEAFieldPowerWork.budget p inputCap exponentCap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p input inputCap height
  unfold SEAFieldPowerWork.budget SEAFieldPowerWork.prepareBudget SchoofBinaryPowerWork.bitBudget
  gcongr

theorem falling_mono (width input count widthCap inputCap : Nat) (length : width ≤ widthCap) (height : input ≤ inputCap) :
    SEAElkiesFallingWork.budget width input count ≤ SEAElkiesFallingWork.budget widthCap inputCap count := by
  have indices := Nat.size_le_size length
  unfold SEAElkiesFallingWork.budget SEAElkiesFallingWork.unitBudget SEAElkiesFallingWork.terminalBudget
  gcongr

theorem scale_height_mono (bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAElkiesMonomialScale.height bits rows columns dx dy ≤ SEAElkiesMonomialScale.height bitsCap rowCap columnCap dx dy := by
  have rowBits := Nat.size_le_size r
  have columnBits := Nat.size_le_size c
  unfold SEAElkiesMonomialScale.height
  gcongr

theorem scale_mono (bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAElkiesMonomialScale.budget bits rows columns dx dy ≤ SEAElkiesMonomialScale.budget bitsCap rowCap columnCap dx dy := by
  have rowBits := Nat.size_le_size r
  have first := falling_mono rows bits dx rowCap bitsCap r height
  have second := falling_mono columns (bits+dx*rows.size) dy columnCap (bitsCap+dx*rowCap.size) c (by gcongr)
  unfold SEAElkiesMonomialScale.budget
  omega

theorem control_mono (bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAElkiesPartialControl.budget rows columns dx dy bits ≤ SEAElkiesPartialControl.budget rowCap columnCap dx dy bitsCap := by
  have indices := Nat.size_le_size (show rows+columns+dx+dy+2 ≤ rowCap+columnCap+dx+dy+2 by omega)
  unfold SEAElkiesPartialControl.budget SEAElkiesPartialControl.rowBudget SEAElkiesPartialControl.price SEAElkiesPartialControl.indexLimit
  dsimp only
  gcongr

theorem monomial_core_mono (reduced : Bool) (p bits cap : Nat) (within : bits ≤ cap) :
    SEAElkiesMonomialWork.coreBudget reduced p bits ≤ SEAElkiesMonomialWork.coreBudget reduced p cap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits cap within
  cases reduced <;> simp only [SEAElkiesMonomialWork.coreBudget,Bool.false_eq_true,ite_false,ite_true] <;> gcongr

theorem monomial_mono (reduced : Bool) (p bits xBits yBits rows columns bitsCap xCap yCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (x : xBits ≤ xCap) (y : yBits ≤ yCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAElkiesMonomialWork.budget reduced p bits xBits yBits rows columns dx dy ≤
      SEAElkiesMonomialWork.budget reduced p bitsCap xCap yCap rowCap columnCap dx dy := by
  have rowBits := Nat.size_le_size r
  have columnBits := Nat.size_le_size c
  have scale := scale_mono bits rows columns bitsCap rowCap columnCap dx dy height r c
  have firstPower := field_power_mono p xBits rows.size xCap rowCap.size x rowBits
  have secondPower := field_power_mono p yBits columns.size yCap columnCap.size y columnBits
  have core := monomial_core_mono reduced p _ _ (scale_height_mono bits rows columns bitsCap rowCap columnCap dx dy height r c)
  unfold SEAElkiesMonomialWork.budget
  gcongr

theorem partial_height_mono (p bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAElkiesPartialWork.height p bits rows columns dx dy ≤ SEAElkiesPartialWork.height p bitsCap rowCap columnCap dx dy := by
  have scaled := scale_height_mono bits rows columns bitsCap rowCap columnCap dx dy height r c
  have terms := Nat.size_le_size (show rows*columns+1 ≤ rowCap*columnCap+1 by gcongr)
  unfold SEAElkiesPartialWork.height SEAElkiesPartialStep.sumBits
  omega

theorem addition_mono (reduced : Bool) (p bits cap : Nat) (within : bits ≤ cap) :
    SEAElkiesPartialStep.addBudget reduced p bits ≤ SEAElkiesPartialStep.addBudget reduced p cap := by
  cases reduced <;> simp only [SEAElkiesPartialStep.addBudget,Bool.false_eq_true,ite_false,ite_true] <;> gcongr

theorem finish_mono (reduced : Bool) (p bits cap : Nat) (within : bits ≤ cap) :
    SEAElkiesPartialWork.finishBudget reduced p bits ≤ SEAElkiesPartialWork.finishBudget reduced p cap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits cap within
  cases reduced <;> simp only [SEAElkiesPartialWork.finishBudget,Bool.false_eq_true,ite_false,ite_true] <;> omega

theorem budget_mono (reduced : Bool) (p bits xBits yBits rows columns bitsCap xCap yCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (x : xBits ≤ xCap) (y : yBits ≤ yCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEAElkiesPartialWork.budget reduced p bits xBits yBits rows columns dx dy ≤
      SEAElkiesPartialWork.budget reduced p bitsCap xCap yCap rowCap columnCap dx dy := by
  have control := control_mono bits rows columns bitsCap rowCap columnCap dx dy height r c
  have monomial := monomial_mono reduced p bits xBits yBits rows columns bitsCap xCap yCap rowCap columnCap dx dy height x y r c
  have rawHeight := partial_height_mono p bits rows columns bitsCap rowCap columnCap dx dy height r c
  have addition := addition_mono reduced p _ _ rawHeight
  have finished := finish_mono reduced p _ _ rawHeight
  unfold SEAElkiesPartialWork.budget
  dsimp only
  gcongr

end Cryptopals.CurvePartialInputPrices
