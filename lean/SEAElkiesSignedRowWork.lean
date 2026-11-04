import SEAElkiesSignedComparisonsWork
import SEAElkiesKernelRuntime

set_option autoImplicit false

/-! Complete source row, stopping before the separately guarded point
advance. Closure rejection skips both comparisons. Otherwise both signs,
appends and all failed comparison prefixes retain their state and work. -/
namespace Cryptopals.SEAElkiesSignedRowWork

open SchoofPointRuntime SchoofPointScheduleBounds SchoofPointBranchRules SchoofReachedWork

abbrev Point := SEAElkiesSignedOppositeWork.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]

def OptionGood (bits count : Nat) (result : Option (List Nat)) : Prop :=
  match result with
  | none => True
  | some history => SEAElkiesSignedMatchesWork.Good bits count history

noncomputable def continued (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) : Run Runtime SchoofPairProductWork.Value (Option (List Nat)) :=
  bind (SEAElkiesSignedComparisonsWork.execute ctx ell scalar frobenius current history)
    (fun saved => returnRun (some saved) 4)

noncomputable def continuedReference (ctx : Context p height width) (ell scalar : Nat)
    (frobenius current : Point) (history : List Nat) : Except SchoofPairProductWork.Value (Option (List Nat)) :=
  (SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history).bind
    (fun saved => .ok (some saved))

def continuedBudget (ctx : Context p height width) (bits count counterBits : Nat) : Nat :=
  SEAElkiesSignedComparisonsWork.budget ctx bits count counterBits+5

theorem continued_checked (ctx : Context p height width) (bits count counterBits ell scalar : Nat)
    (ellBound : ell.size ≤ bits) (scalarBound : scalar.size ≤ bits)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (good : SEAElkiesSignedMatchesWork.Good bits count history)
    (counterBound : (count+1).size ≤ counterBits) :
    Checked ctx 8 (continuedBudget ctx bits count counterBits) (continued ctx ell scalar frobenius current history)
      (continuedReference ctx ell scalar frobenius current history) (OptionGood bits (count+2)) := by
  have joined := checked_bind ctx 8 (SEAElkiesSignedComparisonsWork.budget ctx bits count counterBits) 0 4
    (SEAElkiesSignedComparisonsWork.execute ctx ell scalar frobenius current history)
    (fun saved => returnRun (some saved) 4) (SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history)
    (fun saved => .ok (some saved)) (SEAElkiesSignedMatchesWork.Good bits (count+2)) (OptionGood bits (count+2))
    (SEAElkiesSignedComparisonsWork.checked ctx bits count counterBits ell scalar ellBound scalarBound
      frobenius current hf hc history good counterBound)
    (fun saved savedGood => return_checked ctx (some saved) 4 (OptionGood bits (count+2)) savedGood)
  simpa [continued,continuedReference,continuedBudget,Nat.add_assoc] using joined

noncomputable def execute (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history : List Nat) :
    Run Runtime SchoofPairProductWork.Value (Option (List Nat)) :=
  bind (SEAElkiesKernelRuntime.closure ctx low leading current) (fun closed =>
    if closed then continued ctx ell scalar frobenius current history else returnRun none 4)

noncomputable def reference (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history : List Nat) :
    Except SchoofPairProductWork.Value (Option (List Nat)) :=
  if decide (SEAElkiesKernelPointWork.manual ctx low leading current=([],[])) then
    continuedReference ctx ell scalar frobenius current history else .ok none

def genericBudget (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits count counterBits : Nat) : Nat :=
  SEAElkiesKernelPointWork.budget ctx low leading+SchoofUnitCacheLookupWork.equalityBudget height width+3+
    continuedBudget ctx bits count counterBits+1

theorem checked (ctx : Context p height width) (bits count counterBits ell scalar : Nat)
    (ellBound : ell.size ≤ bits) (scalarBound : scalar.size ≤ bits) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (good : SEAElkiesSignedMatchesWork.Good bits count history)
    (counterBound : (count+1).size ≤ counterBits) :
    Checked ctx 8 (genericBudget ctx low leading bits count counterBits)
      (execute ctx ell scalar low leading frobenius current history)
      (reference ctx ell scalar low leading frobenius current history) (OptionGood bits (count+2)) := by
  let known := decide (SEAElkiesKernelPointWork.manual ctx low leading current=([],[]))
  have tail : Checked ctx 8 (continuedBudget ctx bits count counterBits)
      (if known then continued ctx ell scalar frobenius current history else returnRun none 4)
      (reference ctx ell scalar low leading frobenius current history) (OptionGood bits (count+2)) := by
    cases found : known with
    | true =>
        simpa only [reference,← show known=decide (SEAElkiesKernelPointWork.manual ctx low leading current=([],[])) from rfl,
          found,↓reduceIte] using continued_checked ctx bits count counterBits ell scalar ellBound scalarBound
            frobenius current hf hc history good counterBound
    | false =>
        have small : 4 ≤ continuedBudget ctx bits count counterBits := by unfold continuedBudget; omega
        have weakened := checked_weaken ctx 0 4 8 (continuedBudget ctx bits count counterBits)
          (returnRun none 4) (.ok none) (OptionGood bits (count+2))
          (return_checked ctx none 4 (OptionGood bits (count+2)) trivial) (by omega) small
        simpa only [reference,← show known=decide (SEAElkiesKernelPointWork.manual ctx low leading current=([],[])) from rfl,
          found,Bool.false_eq_true,↓reduceIte] using weakened
  have joined := checked_bind_known ctx 0
    (SEAElkiesKernelPointWork.budget ctx low leading+SchoofUnitCacheLookupWork.equalityBudget height width+3)
    8 (continuedBudget ctx bits count counterBits) (SEAElkiesKernelRuntime.closure ctx low leading current)
    (fun closed => if closed then continued ctx ell scalar frobenius current history else returnRun none 4)
    known (reference ctx ell scalar low leading frobenius current history) (fun _ => True) (OptionGood bits (count+2))
    (SEAElkiesKernelRuntime.closure_checked ctx low leading current hc) (fun _ => tail)
  simpa only [execute,genericBudget,Nat.zero_add] using joined

def budget (ctx : Context p height width) (ell : Nat) (low : List Int) (leading : Int) (history : List Nat) : Nat :=
  genericBudget ctx low leading ell.size history.length (history.length+2).size

theorem complete_checked (ctx : Context p height width) (ell scalar : Nat)
    (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell) :
    Checked ctx 8 (budget ctx ell low leading history) (execute ctx ell scalar low leading frobenius current history)
      (reference ctx ell scalar low leading frobenius current history) (OptionGood ell.size (history.length+2)) := by
  have historyGood : SEAElkiesSignedMatchesWork.Good ell.size history.length history :=
    ⟨Nat.le_refl _,fun value member => Nat.size_le_size (Nat.le_of_lt (range value member).2)⟩
  exact checked ctx ell.size history.length (history.length+2).size ell scalar (Nat.le_refl _)
    (Nat.size_le_size (by omega)) low leading frobenius current hf hc history historyGood
    (Nat.size_le_size (by omega))

theorem returned_some_iff (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history result : List Nat) :
    reference ctx ell scalar low leading frobenius current history=.ok (some result) ↔
      SEAElkiesKernelPointWork.manual ctx low leading current=([],[]) ∧
      SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history=.ok result := by
  by_cases zero : SEAElkiesKernelPointWork.manual ctx low leading current=([],[])
  all_goals
    cases found : SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history <;>
      simp [reference,continuedReference,zero,found,Except.bind]

theorem returned_none_iff (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history : List Nat) :
    reference ctx ell scalar low leading frobenius current history=.ok none ↔
      SEAElkiesKernelPointWork.manual ctx low leading current≠([],[]) := by
  by_cases zero : SEAElkiesKernelPointWork.manual ctx low leading current=([],[])
  all_goals
    cases found : SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history <;>
      simp [reference,continuedReference,zero,found,Except.bind]

theorem reference_error (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history : List Nat) (value : SchoofPairProductWork.Value)
    (failed : reference ctx ell scalar low leading frobenius current history=.error value) : uncached ctx value=none := by
  by_cases zero : SEAElkiesKernelPointWork.manual ctx low leading current=([],[])
  · simp only [reference,zero,decide_true,↓reduceIte,continuedReference] at failed
    cases found : SEAElkiesSignedComparisonsWork.reference ctx ell scalar frobenius current history with
    | error split =>
        rw [found] at failed
        have same : split=value := Except.error.inj failed
        subst value
        exact SEAElkiesSignedComparisonsWork.reference_error ctx ell scalar frobenius current history split found
    | ok saved => rw [found] at failed; cases failed
  · simp only [reference,zero,decide_false,Bool.false_eq_true,↓reduceIte] at failed
    cases failed

theorem returned_range (ctx : Context p height width) (ell scalar : Nat)
    (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (history result : List Nat)
    (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (returned : reference ctx ell scalar low leading frobenius current history=.ok (some result)) :
    ∀ value ∈ result, 0 < value ∧ value < ell :=
  SEAElkiesSignedComparisonsWork.returned_range ctx ell scalar positive half frobenius current history result range
    ((returned_some_iff ctx ell scalar low leading frobenius current history result).mp returned).2

theorem rejected_prefix (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history : List Nat) (state : Runtime)
    (rejected : (SEAElkiesKernelRuntime.closure ctx low leading current state).result=.ok false) :
    execute ctx ell scalar low leading frobenius current history state=
      ⟨.ok none,(SEAElkiesKernelRuntime.closure ctx low leading current state).state,
        (SEAElkiesKernelRuntime.closure ctx low leading current state).cost+5⟩ := by
  unfold execute
  rw [bind_returned _ _ state false rejected]
  simp [returnRun,Nat.add_assoc]

theorem rejected_cache_same (ctx : Context p height width) (ell scalar : Nat) (low : List Int)
    (leading : Int) (frobenius current : Point) (history : List Nat) (state : Runtime)
    (rejected : (SEAElkiesKernelRuntime.closure ctx low leading current state).result=.ok false) :
    (execute ctx ell scalar low leading frobenius current history state).state.units=state.units := by
  rw [rejected_prefix ctx ell scalar low leading frobenius current history state rejected]
  rfl

theorem cache_growth (ctx : Context p height width) (ell scalar : Nat)
    (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (state : Runtime) (valid : Valid ctx state) :
    (execute ctx ell scalar low leading frobenius current history state).state.units.length ≤ state.units.length+8 :=
  (complete_checked ctx ell scalar positive half low leading frobenius current hf hc history range state valid).2.2.1

end Cryptopals.SEAElkiesSignedRowWork
