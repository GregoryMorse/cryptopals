import SchoofPointScalarWork
import SchoofCandidateListWork

set_option autoImplicit false

/-! Candidate scans with source-order match emission. The final unused
addition is omitted. A split retains the cost of every preceding match
append, comparison and addition. Manual reverse/unique selection completes
the mathematical list route without a list-library correctness premise. -/
namespace Cryptopals.SchoofPointScanWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointExceptionValues
open SchoofCandidateListWork SchoofPointScalarWork

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def ListGood (limit : Nat) (values : List Nat) : Prop :=
  values.length≤limit ∧ ∀ entry∈values, entry<limit

def finish (saved : List Nat) : Run Runtime Value (List Nat) :=
  returnRun (reverseValue saved []) (reverseFee saved)

def finishBudget (limit : Nat) : Nat := 2+limit*(Nat.size limit+4)

theorem finish_checked (ctx : Context p height width) (limit : Nat) (saved : List Nat)
    (good : ListGood limit saved) :
    Checked ctx 0 (finishBudget limit) (finish saved) (.ok (reverseValue saved [])) (ListGood limit) := by
  have valueGood : ListGood limit (reverseValue saved []) := by
    simpa only [ListGood,reverse_value,List.append_nil,List.length_reverse,List.mem_reverse] using good
  have fee := reverse_fee_bound limit saved good.2
  have count := Nat.mul_le_mul_right (Nat.size limit+4) good.1
  exact checked_weaken ctx 0 (reverseFee saved) 0 (finishBudget limit) _ _ _
    (return_checked ctx _ (reverseFee saved) (ListGood limit) valueGood) le_rfl (by unfold finishBudget; omega)

def queries (remaining : Nat) : Nat := 10*remaining-6
def laterQueries (remaining : Nat) : Nat := if remaining=0 then 0 else 6+queries remaining

theorem queries_step (remaining : Nat) : 4+laterQueries remaining=queries (remaining+1) := by
  unfold laterQueries queries
  split <;> omega

def loopFee (limit : Nat) : Nat := Nat.size limit+2
def guardFee (limit : Nat) : Nat := Nat.size limit+4
def incrementFee (limit : Nat) : Nat := Nat.size limit+2

def scanBudget (ctx : Context p height width) (limit remaining : Nat) : Nat :=
  loopFee limit+finishBudget limit+1+
    remaining*(SchoofPointEqualityWork.sameBudget ctx+SchoofPointHostWork.addBudget ctx+4*Nat.size limit+24)

def nextBudget (ctx : Context p height width) (limit remaining : Nat) : Nat :=
  SchoofPointHostWork.addBudget ctx+(incrementFee limit+scanBudget ctx limit remaining+1)+1

noncomputable def collect (ctx : Context p height width) (input : List Int) (limit : Nat)
    (target image : Point) : Nat → Nat → Point → List Nat → Run Runtime Value (List Nat)
  | 0, _, _, saved => charge (loopFee limit) (finish saved)
  | remaining+1, index, candidate, saved =>
      charge (loopFee limit) (bind (SchoofPointEqualityWork.samePoint ctx target candidate)
        (fun flag => bind (returnRun (remember flag index saved) (rememberFee flag index))
          (fun updated => charge (guardFee limit) (if remaining=0 then finish updated else
            bind (SchoofPointHostWork.addHost ctx input candidate image)
              (fun next => charge (incrementFee limit) (collect ctx input limit target image remaining (index+1) next updated))))))

noncomputable def collectReference (ctx : Context p height width) (input : List Int)
    (target image : Point) : Nat → Nat → Point → List Nat → Except Value (List Nat)
  | 0, _, _, saved => .ok (reverseValue saved [])
  | remaining+1, index, candidate, saved =>
      (SchoofPointEqualityWork.sameReference ctx target candidate).bind (fun flag =>
        let updated := remember flag index saved
        if remaining=0 then .ok (reverseValue updated []) else
          (SchoofPointAdditionWork.addReference ctx input candidate image).bind
            (fun next => collectReference ctx input target image remaining (index+1) next updated))

theorem collect_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (limit : Nat) (target image : Point)
    (targetGood : GoodPoint p height width target) (imageGood : GoodPoint p height width image)
    (remaining index : Nat) (candidate : Point) (candidateGood : GoodPoint p height width candidate)
    (saved : List Nat) (room : saved.length+remaining≤limit) (indices : index+remaining≤limit)
    (bounded : ∀ entry∈saved, entry<limit) :
    Checked ctx (queries remaining) (scanBudget ctx limit remaining)
      (collect ctx input limit target image remaining index candidate saved)
      (collectReference ctx input target image remaining index candidate saved) (ListGood limit) := by
  induction remaining generalizing index candidate saved with
  | zero =>
      have done := charge_checked ctx (loopFee limit) 0 (finishBudget limit) (finish saved)
        (.ok (reverseValue saved [])) (ListGood limit)
        (finish_checked ctx limit saved ⟨by simpa only [Nat.add_zero] using room,bounded⟩)
      simpa only [collect,collectReference,queries,scanBudget,Nat.mul_zero,Nat.zero_mul,Nat.add_zero,Nat.zero_sub] using done
  | succ remaining ih =>
      have afterMatch (flag : Bool) :
          Checked ctx (laterQueries remaining)
            (rememberFee flag index+(guardFee limit+nextBudget ctx limit remaining+1)+1)
            (bind (returnRun (remember flag index saved) (rememberFee flag index))
              (fun updated => charge (guardFee limit) (if remaining=0 then finish updated else
                bind (SchoofPointHostWork.addHost ctx input candidate image)
                  (fun next => charge (incrementFee limit) (collect ctx input limit target image remaining (index+1) next updated)))))
            (if remaining=0 then .ok (reverseValue (remember flag index saved) []) else
              (SchoofPointAdditionWork.addReference ctx input candidate image).bind
                (fun next => collectReference ctx input target image remaining (index+1) next (remember flag index saved)))
            (ListGood limit) := by
        have savedGood := remember_invariant flag index remaining limit saved room indices bounded
        have nextChecked : Checked ctx (laterQueries remaining) (nextBudget ctx limit remaining)
            (if remaining=0 then finish (remember flag index saved) else
              bind (SchoofPointHostWork.addHost ctx input candidate image)
                (fun next => charge (incrementFee limit) (collect ctx input limit target image remaining (index+1) next (remember flag index saved))))
            (if remaining=0 then .ok (reverseValue (remember flag index saved) []) else
              (SchoofPointAdditionWork.addReference ctx input candidate image).bind
                (fun next => collectReference ctx input target image remaining (index+1) next (remember flag index saved)))
            (ListGood limit) := by
          by_cases last : remaining=0
          · have done := finish_checked ctx limit (remember flag index saved)
              ⟨by simpa only [last,Nat.add_zero] using savedGood.1,savedGood.2⟩
            have widened := checked_weaken ctx 0 (finishBudget limit) 0 (nextBudget ctx limit remaining)
              _ _ _ done le_rfl (by unfold nextBudget incrementFee scanBudget; omega)
            simpa only [last,laterQueries,↓reduceIte] using widened
          · have joined := checked_bind ctx 6 (SchoofPointHostWork.addBudget ctx) (queries remaining)
              (incrementFee limit+scanBudget ctx limit remaining+1)
              (SchoofPointHostWork.addHost ctx input candidate image)
              (fun next => charge (incrementFee limit) (collect ctx input limit target image remaining (index+1) next (remember flag index saved)))
              (SchoofPointAdditionWork.addReference ctx input candidate image)
              (fun next => collectReference ctx input target image remaining (index+1) next (remember flag index saved))
              (GoodPoint p height width) (ListGood limit)
              (SchoofPointHostWork.add_checked ctx input inputBound candidate image candidateGood imageGood)
              (fun next good => charge_checked ctx (incrementFee limit) (queries remaining) (scanBudget ctx limit remaining)
                _ _ _ (ih (index+1) next good (remember flag index saved) savedGood.1 (by omega) savedGood.2))
            simpa only [laterQueries,ite_eq_right last,nextBudget] using joined
        have guardChecked := charge_checked ctx (guardFee limit) (laterQueries remaining)
          (nextBudget ctx limit remaining) _ _ _ nextChecked
        have joined := checked_bind_known ctx 0 (rememberFee flag index) (laterQueries remaining)
          (guardFee limit+nextBudget ctx limit remaining+1)
          (returnRun (remember flag index saved) (rememberFee flag index))
          (fun updated => charge (guardFee limit) (if remaining=0 then finish updated else
            bind (SchoofPointHostWork.addHost ctx input candidate image)
              (fun next => charge (incrementFee limit) (collect ctx input limit target image remaining (index+1) next updated))))
          (remember flag index saved) _ (fun _ => True) (ListGood limit)
          (return_checked ctx _ _ (fun _ => True) trivial) (fun _ => guardChecked)
        simpa only [Nat.zero_add] using joined
      have commonAfter (flag : Bool) : Checked ctx (laterQueries remaining)
          ((Nat.size limit+4)+(guardFee limit+nextBudget ctx limit remaining+1)+1)
          _ _ (ListGood limit) :=
        checked_weaken ctx _ _ _ _ _ _ _ (afterMatch flag) le_rfl
          (by have bound := remember_fee_bound flag index limit (by omega); omega)
      have compared := checked_bind ctx 4 (SchoofPointEqualityWork.sameBudget ctx) (laterQueries remaining)
        ((Nat.size limit+4)+(guardFee limit+nextBudget ctx limit remaining+1)+1)
        (SchoofPointEqualityWork.samePoint ctx target candidate) _
        (SchoofPointEqualityWork.sameReference ctx target candidate) _
        (fun _ => True) (ListGood limit)
        (SchoofPointEqualityWork.same_checked ctx target candidate targetGood candidateGood)
        (fun flag _ => commonAfter flag)
      have charged := charge_checked ctx (loopFee limit) _ _ _ _ _ compared
      have workOrder : loopFee limit+(SchoofPointEqualityWork.sameBudget ctx+
          ((Nat.size limit+4)+(guardFee limit+nextBudget ctx limit remaining+1)+1)+1)+1≤
            scanBudget ctx limit (remaining+1) := by
        unfold loopFee guardFee nextBudget incrementFee scanBudget
        nlinarith
      have widened := checked_weaken ctx _ _ (queries (remaining+1)) (scanBudget ctx limit (remaining+1))
        _ _ _ charged (by rw [queries_step]) workOrder
      simpa only [collect,collectReference] using widened

noncomputable def matchesReference (ctx : Context p height width) (input : List Int)
    (target image : Point) (remaining index : Nat) (candidate : Point) : Except Value (List Nat) :=
  toExcept (SchoofIntegerExceptions.matchesFrom (manualArithmetic ctx)
    (SchoofPointDoubleWork.coefficient ctx input) target image remaining index candidate)

theorem matches_step (ctx : Context p height width) (input : List Int)
    (target image : Point) (remaining index : Nat) (candidate : Point) :
    matchesReference ctx input target image (remaining+1) index candidate=
      (SchoofPointEqualityWork.sameReference ctx target candidate).bind (fun flag =>
        if remaining=0 then .ok (if flag then [index] else []) else
          (SchoofPointAdditionWork.addReference ctx input candidate image).bind (fun next =>
            (matchesReference ctx input target image remaining (index+1) next).bind
              (fun tail => .ok ((if flag then [index] else [])++tail)))) := by
  simp only [matchesReference,SchoofIntegerExceptions.matchesFrom,bind_result,apply_ite,returned]
  rfl

theorem collect_reference (ctx : Context p height width) (input : List Int)
    (target image : Point) (remaining index : Nat) (candidate : Point) (saved : List Nat) :
    collectReference ctx input target image remaining index candidate saved=
      (matchesReference ctx input target image remaining index candidate).bind
        (fun tail => .ok (saved.reverse++tail)) := by
  induction remaining generalizing index candidate saved with
  | zero => simp only [collectReference,matchesReference,SchoofIntegerExceptions.matchesFrom,
      returned,Except.bind,reverse_value,List.append_nil]
  | succ remaining ih =>
      rw [collectReference,matches_step]
      cases comparison : SchoofPointEqualityWork.sameReference ctx target candidate with
      | error value => rfl
      | ok flag =>
          simp only [Except.bind]
          by_cases last : remaining=0
          · simp only [ite_eq_left last,reverse_value,List.append_nil,remember_reverse]
          · simp only [ite_eq_right last]
            cases addition : SchoofPointAdditionWork.addReference ctx input candidate image with
            | error value => rfl
            | ok next =>
                simp only [Except.bind,ih]
                cases tail : matchesReference ctx input target image remaining (index+1) next with
                | error value => rfl
                | ok values => simp only [remember_reverse,List.append_assoc]

noncomputable def scan (ctx : Context p height width) (input : List Int) (limit : Nat)
    (target image : Point) : Run Runtime Value (List Nat) :=
  collect ctx input limit target image limit 0 (SchoofPointDoubleWork.infinite ctx) []

theorem scan_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (limit : Nat) (target image : Point)
    (targetGood : GoodPoint p height width target) (imageGood : GoodPoint p height width image) :
    Checked ctx (queries limit) (scanBudget ctx limit limit) (scan ctx input limit target image)
      (matchesReference ctx input target image limit 0 (SchoofPointDoubleWork.infinite ctx)) (ListGood limit) := by
  have checked := collect_checked ctx input inputBound limit target image targetGood imageGood limit 0
    (SchoofPointDoubleWork.infinite ctx) (infinity_good ctx) [] (by simp) (by simp) (by simp)
  have identity (answer : Except Value (List Nat)) : answer.bind (fun values => .ok values)=answer := by
    cases answer <;> rfl
  simpa only [scan,collect_reference,List.reverse_nil,List.nil_append,identity] using checked

theorem scan_failed_query (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (limit : Nat) (target image : Point)
    (targetGood : GoodPoint p height width target) (imageGood : GoodPoint p height width image)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (scan ctx input limit target image state).result=.error value) : uncached ctx value=none :=
  failed_query (manualArithmetic ctx)
    (SchoofIntegerExceptions.matchesFrom (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input)
      target image limit 0 (SchoofPointDoubleWork.infinite ctx)) value
    ((scan_checked ctx input inputBound limit target image targetGood imageGood state valid).1.symm.trans failed)

end Cryptopals.SchoofPointScanWork
