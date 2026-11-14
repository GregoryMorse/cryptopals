import CurvePartialInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete scalar-tangent partial prices. The sparse arithmetic record
is compared componentwise, then instantiated with the actual manual jet
arithmetic. Both the value and tangent operations, including powers and
raw falling-factor coefficients, are retained. -/
namespace Cryptopals.CurveJetPartialInputPrices

theorem term_mono (prices caps : SEASparsePartialCore.Prices)
    (bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (constant : prices.constant ≤ caps.constant) (mul : prices.mul ≤ caps.mul) (power : prices.power ≤ caps.power)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEASparsePartialCore.termBudget prices bits rows columns dx dy ≤
      SEASparsePartialCore.termBudget caps bitsCap rowCap columnCap dx dy := by
  have scaled := CurvePartialInputPrices.scale_mono bits rows columns bitsCap rowCap columnCap dx dy height r c
  have rowBits := Nat.size_le_size r
  have columnBits := Nat.size_le_size c
  unfold SEASparsePartialCore.termBudget
  gcongr

theorem sparse_mono (prices caps : SEASparsePartialCore.Prices)
    (bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (constant : prices.constant ≤ caps.constant) (add : prices.add ≤ caps.add)
    (mul : prices.mul ≤ caps.mul) (power : prices.power ≤ caps.power)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEASparsePartialWork.budget prices bits rows columns dx dy ≤
      SEASparsePartialWork.budget caps bitsCap rowCap columnCap dx dy := by
  have term := term_mono prices caps bits rows columns bitsCap rowCap columnCap dx dy constant mul power height r c
  have control := CurvePartialInputPrices.control_mono bits rows columns bitsCap rowCap columnCap dx dy height r c
  unfold SEASparsePartialWork.budget SEASparsePartialWork.perTerm
  gcongr

theorem constant_mono (p bits cap : Nat) (within : bits ≤ cap) :
    SEATangentPartialInstance.constantBudget p bits ≤ SEATangentPartialInstance.constantBudget p cap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits cap within
  unfold SEATangentPartialInstance.constantBudget
  omega

theorem power_mono (p bits cap : Nat) (within : bits ≤ cap) :
    SEATangentPartialInstance.powerBudget p bits ≤ SEATangentPartialInstance.powerBudget p cap := by
  have raised := SEATangentPartialInstance.scalar_power_budget_mono p bits cap within
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits cap within
  unfold SEATangentPartialInstance.powerBudget SEATangentWork.exponentControlBudget
  gcongr

theorem exponent_bits_mono (rows columns rowCap columnCap : Nat) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEASparsePartialCore.exponentBits rows columns ≤ SEASparsePartialCore.exponentBits rowCap columnCap := by
  have rowBits := Nat.size_le_size r
  have columnBits := Nat.size_le_size c
  unfold SEASparsePartialCore.exponentBits
  gcongr

theorem budget_mono (p bits rows columns bitsCap rowCap columnCap dx dy : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    SEATangentPartialWork.budget p bits rows columns dx dy ≤ SEATangentPartialWork.budget p bitsCap rowCap columnCap dx dy := by
  have scaled := CurvePartialInputPrices.scale_height_mono bits rows columns bitsCap rowCap columnCap dx dy height r c
  have powers := exponent_bits_mono rows columns rowCap columnCap r c
  unfold SEATangentPartialWork.budget
  exact sparse_mono _ _ bits rows columns bitsCap rowCap columnCap dx dy
    (constant_mono p _ _ scaled) (Nat.le_refl _) (Nat.le_refl _) (power_mono p _ _ powers) height r c

end Cryptopals.CurveJetPartialInputPrices
