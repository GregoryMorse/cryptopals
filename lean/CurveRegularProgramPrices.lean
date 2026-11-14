import CurveJetPartialInputPrices
import SEARegularTargetWork

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Source-program price comparison for the regular scalar/jet target.
All literal repeated partials, guards and attempted divisions remain in
the code. Parameter changes affect only their actual constant payloads;
register indices and the static operation schedules are unchanged. -/
namespace Cryptopals.CurveRegularProgramPrices

open SEAProgramWork

theorem program_mono (prices caps : Prices)
    (constant : ∀ value, prices.constant value ≤ caps.constant value)
    (unary : ∀ op, prices.unary op ≤ caps.unary op)
    (binary : ∀ op, prices.binary op ≤ caps.binary op) (code : List Instruction) :
    SEAProgramWork.budget prices code ≤ SEAProgramWork.budget caps code := by
  induction code with
  | nil => exact Nat.le_refl _
  | cons first rest ih =>
      have head : SEAProgramWork.price prices first ≤ SEAProgramWork.price caps first := by
        cases first with
        | constant value => exact constant value
        | unary op source => exact unary op
        | binary op left right => exact binary op
      simp only [SEAProgramWork.budget]
      omega

theorem scalar_constant (p bits rows columns bitsCap rowCap columnCap : Nat) (value cap : Int)
    (within : value.natAbs.size ≤ cap.natAbs.size) :
    (SEARegularScalarInstance.prices p bits rows columns).constant value ≤
      (SEARegularScalarInstance.prices p bitsCap rowCap columnCap).constant cap :=
  Nat.add_le_add_right (SEAFieldScalarWork.normalize_budget_mono p _ _ within) 1

theorem jet_constant (p bits rows columns bitsCap rowCap columnCap : Nat) (value cap : Int)
    (within : value.natAbs.size ≤ cap.natAbs.size) :
    (SEARegularJetInstance.prices p bits rows columns).constant value ≤
      (SEARegularJetInstance.prices p bitsCap rowCap columnCap).constant cap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p _ _ within
  dsimp only [SEARegularJetInstance.prices,SEAFieldTangentWork.prices]
  omega

theorem scalar_unary (p bits rows columns bitsCap rowCap columnCap : Nat) (op : Unary) :
    (SEARegularScalarInstance.prices p bits rows columns).unary op =
      (SEARegularScalarInstance.prices p bitsCap rowCap columnCap).unary op := by
  cases op <;> rfl

theorem jet_unary (p bits rows columns bitsCap rowCap columnCap : Nat) (op : Unary) :
    (SEARegularJetInstance.prices p bits rows columns).unary op =
      (SEARegularJetInstance.prices p bitsCap rowCap columnCap).unary op := by
  cases op <;> rfl

theorem scalar_binary (p bits rows columns bitsCap rowCap columnCap : Nat) (op : Binary)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    (SEARegularScalarInstance.prices p bits rows columns).binary op ≤
      (SEARegularScalarInstance.prices p bitsCap rowCap columnCap).binary op := by
  cases op with
  | add => exact Nat.le_refl _
  | sub => exact Nat.le_refl _
  | mul => exact Nat.le_refl _
  | div => exact Nat.le_refl _
  | partialDerivative dx dy =>
      exact CurvePartialInputPrices.budget_mono true p bits p.size p.size rows columns bitsCap p.size p.size rowCap columnCap dx dy
        height (Nat.le_refl _) (Nat.le_refl _) r c

theorem jet_binary (p bits rows columns bitsCap rowCap columnCap : Nat) (op : Binary)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) :
    (SEARegularJetInstance.prices p bits rows columns).binary op ≤
      (SEARegularJetInstance.prices p bitsCap rowCap columnCap).binary op := by
  cases op with
  | add => exact Nat.le_refl _
  | sub => exact Nat.le_refl _
  | mul => exact Nat.le_refl _
  | div => exact Nat.le_refl _
  | partialDerivative dx dy => exact CurveJetPartialInputPrices.budget_mono p bits rows columns bitsCap rowCap columnCap dx dy height r c

theorem scalar_same_code (p bits rows columns bitsCap rowCap columnCap : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (code : List Instruction) :
    SEAProgramWork.budget (SEARegularScalarInstance.prices p bits rows columns) code ≤
      SEAProgramWork.budget (SEARegularScalarInstance.prices p bitsCap rowCap columnCap) code :=
  program_mono _ _ (fun value => scalar_constant p bits rows columns bitsCap rowCap columnCap value value (Nat.le_refl _))
    (fun op => (scalar_unary p bits rows columns bitsCap rowCap columnCap op).le)
    (fun op => scalar_binary p bits rows columns bitsCap rowCap columnCap op height r c) code

theorem jet_same_code (p bits rows columns bitsCap rowCap columnCap : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (code : List Instruction) :
    SEAProgramWork.budget (SEARegularJetInstance.prices p bits rows columns) code ≤
      SEAProgramWork.budget (SEARegularJetInstance.prices p bitsCap rowCap columnCap) code :=
  program_mono _ _ (fun value => jet_constant p bits rows columns bitsCap rowCap columnCap value value (Nat.le_refl _))
    (fun op => (jet_unary p bits rows columns bitsCap rowCap columnCap op).le)
    (fun op => jet_binary p bits rows columns bitsCap rowCap columnCap op height r c) code

theorem prepare_code_mono (prices : Prices) (ell level scale scaleCap : Nat)
    (positive : prices.constant (scale : Int) ≤ prices.constant (scaleCap : Int))
    (negative : prices.constant (-(scale : Int)) ≤ prices.constant (-(scaleCap : Int))) :
    SEAProgramWork.budget prices (SEARegularTargetProgram.prepareCode ell scale) ≤
      SEAProgramWork.budget prices (SEARegularTargetProgram.prepareCode level scaleCap) := by
  simp only [SEARegularTargetProgram.prepareCode,SEAProgramWork.budget,SEAProgramWork.price]
  gcongr

theorem fourth_code_mono (prices : Prices) (ell level scale scaleCap : Nat)
    (positive : prices.constant (scale : Int) ≤ prices.constant (scaleCap : Int))
    (negative : prices.constant (-(scale : Int)) ≤ prices.constant (-(scaleCap : Int)))
    (auxiliary : prices.constant (ell : Int) ≤ prices.constant (level : Int)) :
    SEAProgramWork.budget prices (SEARegularTargetProgram.fourthCode ell scale) ≤
      SEAProgramWork.budget prices (SEARegularTargetProgram.fourthCode level scaleCap) := by
  simp only [SEARegularTargetProgram.fourthCode,SEAProgramWork.budget,SEAProgramWork.price]
  gcongr

theorem finish_code_mono (prices : Prices) (ell level scale scaleCap : Nat)
    (positive : prices.constant (ell : Int) ≤ prices.constant (level : Int))
    (negative : prices.constant (-(ell : Int)) ≤ prices.constant (-(level : Int))) :
    SEAProgramWork.budget prices (SEARegularTargetProgram.finishCode ell scale) ≤
      SEAProgramWork.budget prices (SEARegularTargetProgram.finishCode level scaleCap) := by
  simp only [SEARegularTargetProgram.finishCode,SEAProgramWork.budget,SEAProgramWork.price]
  gcongr

theorem prepare_budget_bound (p bits rows columns ell scale bitsCap rowCap columnCap level scaleCap : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (s : scale ≤ scaleCap) :
    SEARegularTargetWork.prepareBudget p bits rows columns ell scale ≤
      SEARegularTargetWork.prepareBudget p bitsCap rowCap columnCap level scaleCap := by
  have same := scalar_same_code p bits rows columns bitsCap rowCap columnCap height r c (SEARegularTargetProgram.prepareCode ell scale)
  have indices := Nat.size_le_size s
  have changed := prepare_code_mono (SEARegularScalarInstance.prices p bitsCap rowCap columnCap) ell level scale scaleCap
    (scalar_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_natCast] using indices))
    (scalar_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_neg,Int.natAbs_natCast] using indices))
  exact same.trans changed

theorem fourth_budget_bound (p bits rows columns ell scale bitsCap rowCap columnCap level scaleCap : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (auxiliary : ell ≤ level) (s : scale ≤ scaleCap) :
    SEARegularTargetWork.fourthBudget p bits rows columns ell scale ≤
      SEARegularTargetWork.fourthBudget p bitsCap rowCap columnCap level scaleCap := by
  have same := jet_same_code p bits rows columns bitsCap rowCap columnCap height r c (SEARegularTargetProgram.fourthCode ell scale)
  have indices := Nat.size_le_size s
  have levelBits := Nat.size_le_size auxiliary
  have changed := fourth_code_mono (SEARegularJetInstance.prices p bitsCap rowCap columnCap) ell level scale scaleCap
    (jet_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_natCast] using indices))
    (jet_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_neg,Int.natAbs_natCast] using indices))
    (jet_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_natCast] using levelBits))
  exact Nat.add_le_add_right (same.trans changed) 1

theorem finish_budget_bound (p bits rows columns ell scale bitsCap rowCap columnCap level scaleCap : Nat)
    (height : bits ≤ bitsCap) (r : rows ≤ rowCap) (c : columns ≤ columnCap) (auxiliary : ell ≤ level) :
    SEARegularTargetWork.finishBudget p bits rows columns ell scale ≤
      SEARegularTargetWork.finishBudget p bitsCap rowCap columnCap level scaleCap := by
  have same := scalar_same_code p bits rows columns bitsCap rowCap columnCap height r c (SEARegularTargetProgram.finishCode ell scale)
  have indices := Nat.size_le_size auxiliary
  have changed := finish_code_mono (SEARegularScalarInstance.prices p bitsCap rowCap columnCap) ell level scale scaleCap
    (scalar_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_natCast] using indices))
    (scalar_constant p bitsCap rowCap columnCap bitsCap rowCap columnCap _ _ (by simpa only [Int.natAbs_neg,Int.natAbs_natCast] using indices))
  exact same.trans changed

end Cryptopals.CurveRegularProgramPrices
