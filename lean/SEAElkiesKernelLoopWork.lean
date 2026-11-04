import SEAElkiesKernelRowWork

set_option autoImplicit false

/-! Every descending coefficient is executed, including zero. The row
index is the remaining-list length, matching the descending source index.
All arithmetic state and the final loop test remain in the cost. -/
namespace Cryptopals.SEAElkiesKernelLoopWork

open SchoofCubicCacheWork SchoofPointRuntime SchoofUnitCacheLookupWork
open SEAElkiesKernelRowWork

abbrev Value := SEAElkiesKernelRowWork.Value

def finalCost : Nat := SchoofSchoolbookWork.charge (-1:Int) 0+2

def execute {p height width : Nat} (ctx : Context p height width) (X Z2 : Value) :
    List Int → Acc → State → SchoofBinaryPowerWork.Step Acc State
  | [],acc,state => ⟨acc,state,finalCost⟩
  | coefficient::rest,acc,state =>
      let first := SEAElkiesKernelRowWork.execute ctx X Z2 acc coefficient rest.length state
      let later := execute ctx X Z2 rest first.value first.state
      ⟨later.value,later.state,first.cost+later.cost+1⟩

def budget {p height width : Nat} (ctx : Context p height width) (inputBits counterBits count : Nat) : Nat :=
  count*(SEAElkiesKernelRowWork.budget ctx inputBits counterBits+1)+finalCost

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem execute_closed (ctx : Context p height width) (inputBits counterBits : Nat)
    (X Z2 : Value) (xGood : GoodValue p height width X) (zGood : GoodValue p height width Z2)
    (coefficients : List Int) (coefficientBound : ∀ value ∈ coefficients, value.natAbs.size ≤ inputBits)
    (counterBound : coefficients.length.size ≤ counterBits) (acc : Acc) (accGood : GoodAcc p height width acc)
    (state : State) (valid : BoundedState p height width state) :
    GoodAcc p height width (execute ctx X Z2 coefficients acc state).value ∧
      BoundedState p height width (execute ctx X Z2 coefficients acc state).state ∧
      (execute ctx X Z2 coefficients acc state).cost+
        potential height ctx.initial.length width (execute ctx X Z2 coefficients acc state).state ≤
        budget ctx inputBits counterBits coefficients.length+potential height ctx.initial.length width state := by
  induction coefficients generalizing acc state with
  | nil => exact ⟨accGood,valid,by simp only [execute,budget,List.length_nil,Nat.zero_mul,Nat.zero_add,Nat.le_refl]⟩
  | cons coefficient rest ih =>
      let first := SEAElkiesKernelRowWork.execute ctx X Z2 acc coefficient rest.length state
      let later := execute ctx X Z2 rest first.value first.state
      have indexBound : rest.length.size ≤ counterBits := Nat.size_le.mpr
        (lt_of_le_of_lt (by simp only [List.length_cons]; omega : rest.length ≤ (coefficient::rest).length)
          (Nat.size_le.mp counterBound))
      have hf := SEAElkiesKernelRowWork.execute_closed ctx inputBits counterBits X Z2 xGood zGood acc accGood
        coefficient (coefficientBound coefficient List.mem_cons_self) rest.length indexBound state valid
      have hl := ih (fun value member => coefficientBound value (List.mem_cons_of_mem coefficient member))
        indexBound first.value hf.1 first.state hf.2.1
      refine ⟨hl.1,hl.2.1,?_⟩
      have cf : first.cost+potential height ctx.initial.length width first.state ≤
          SEAElkiesKernelRowWork.budget ctx inputBits counterBits+potential height ctx.initial.length width state := hf.2.2
      have cl : later.cost+potential height ctx.initial.length width later.state ≤
          budget ctx inputBits counterBits rest.length+potential height ctx.initial.length width first.state := hl.2.2
      change first.cost+later.cost+1+potential height ctx.initial.length width later.state ≤ _
      simp only [List.length_cons,budget,Nat.add_mul,Nat.one_mul] at cl ⊢
      omega

theorem state_correct (ctx : Context p height width) (X Z2 : Value) (coefficients : List Int)
    (acc : Acc) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    Correct p ctx.initial ctx.cubic (execute ctx X Z2 coefficients acc state).state := by
  induction coefficients generalizing acc state with
  | nil => exact correct
  | cons coefficient rest ih =>
      exact ih _ _ (SEAElkiesKernelRowWork.state_correct ctx X Z2 acc coefficient rest.length state correct)

def manual (ctx : Context p height width) (X Z2 : Value) (coefficients : List Int) (acc : Acc) : Acc :=
  coefficients.foldl (SEAElkiesKernelRowWork.manual ctx X Z2) acc

theorem erases (ctx : Context p height width) (X Z2 : Value) (coefficients : List Int)
    (acc : Acc) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    (execute ctx X Z2 coefficients acc state).value=manual ctx X Z2 coefficients acc := by
  induction coefficients generalizing acc state with
  | nil => rfl
  | cons coefficient rest ih =>
      let first := SEAElkiesKernelRowWork.execute ctx X Z2 acc coefficient rest.length state
      have hc := SEAElkiesKernelRowWork.state_correct ctx X Z2 acc coefficient rest.length state correct
      change (execute ctx X Z2 rest first.value first.state).value=_
      rw [ih first.value first.state hc]
      change manual ctx X Z2 rest first.value=manual ctx X Z2 rest (SEAElkiesKernelRowWork.manual ctx X Z2 acc coefficient)
      rw [SEAElkiesKernelRowWork.erases ctx X Z2 acc coefficient rest.length state correct]

end Cryptopals.SEAElkiesKernelLoopWork
