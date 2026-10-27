import SchoofOddTorsionChecksWork
import SchoofCompleteAttemptCorrectness

set_option autoImplicit false

/-! Compose the once-only derivative/cubic checks with the first actual
trace continuation, retaining the cache they reached. The constructor is
not repeated, nor are these global checks inserted into child retries. -/
namespace Cryptopals.SchoofVerifiedInitialAttemptWork

open SchoofSignedProductWork SchoofPointRuntime SchoofPointSchedules
open SchoofPreparedStartContracts SchoofReachedWork SchoofPointBranchRules

abbrev Value := SchoofPairProductWork.Value
abbrev Prepared := SchoofPreparedInitializationWork.Prepared

inductive Result where
  | initializationRejected
  | squarefreeRejected
  | cubicRejected
  | attempt (answer : SchoofPreparedAttemptWork.Result)
  deriving DecidableEq

def Good (ell : Nat) : Result → Prop
  | .attempt answer => SchoofPreparedAttemptWork.ResultGood ell answer
  | _ => True

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def continueRun (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) : SchoofOddTorsionChecksWork.Status → Run Runtime Value Result
  | .squarefreeRejected => returnRun .squarefreeRejected 8
  | .cubicRejected => returnRun .cubicRejected 8
  | .accepted => bind (SchoofPreparedAttemptWork.afterRead ctx field ell a prepared)
      (fun answer => returnRun (.attempt answer) 8)

noncomputable def continueReference (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) : SchoofOddTorsionChecksWork.Status → Except Value Result
  | .squarefreeRejected => .ok .squarefreeRejected
  | .cubicRejected => .ok .cubicRejected
  | .accepted => (SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
      (SchoofPreparedPointReads.pointReference ctx prepared.root)).bind (fun answer => .ok (.attempt answer))

def continuationBudget (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  SchoofPreparedAttemptWork.readBudget ctx field ell fieldBits indexBits+9

theorem continuation_checked (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : Bounded height width [a]) (prepared : Prepared) (generated : Generated ctx prepared)
    (status : SchoofOddTorsionChecksWork.Status) :
    Checked ctx (SchoofPointTraceWork.traceQueries field.toNat ell) (continuationBudget ctx field ell fieldBits indexBits)
      (continueRun ctx field ell a prepared status) (continueReference ctx field ell a prepared status) (Good ell) := by
  cases status with
  | squarefreeRejected =>
      exact checked_weaken ctx 0 8 _ _ _ _ _ (return_checked ctx Result.squarefreeRejected 8 (Good ell) trivial)
        (by omega) (by unfold continuationBudget; omega)
  | cubicRejected =>
      exact checked_weaken ctx 0 8 _ _ _ _ _ (return_checked ctx Result.cubicRejected 8 (Good ell) trivial)
        (by omega) (by unfold continuationBudget; omega)
  | accepted =>
      have joined := checked_bind ctx (SchoofPointTraceWork.traceQueries field.toNat ell)
        (SchoofPreparedAttemptWork.readBudget ctx field ell fieldBits indexBits) 0 8
        (SchoofPreparedAttemptWork.afterRead ctx field ell a prepared) (fun answer => returnRun (.attempt answer) 8)
        (SchoofPreparedAttemptWork.afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root))
        (fun answer => .ok (.attempt answer)) (SchoofPreparedAttemptWork.ResultGood ell) (Good ell)
        (SchoofPreparedAttemptWork.after_read_checked ctx wide field ell fieldBits indexBits fieldBound indexBound a aBound prepared generated)
        (fun answer good => return_checked ctx (Result.attempt answer) 8 (Good ell) good)
      simpa only [continueRun,continueReference,continuationBudget,Nat.add_zero,Nat.add_assoc] using joined

noncomputable def afterConstruction (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (state : Runtime) (valid : Valid ctx state) : Report Runtime Value Result :=
  bind (fun _ => SchoofOddTorsionChecksWork.execute ctx state valid) (continueRun ctx field ell a prepared) state

noncomputable def afterReference (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (state : Runtime) (valid : Valid ctx state) : Except Value Result :=
  (SchoofOddTorsionChecksWork.execute ctx state valid).result.bind (continueReference ctx field ell a prepared)

def afterBudget (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  SchoofOddTorsionChecksWork.budget ctx+continuationBudget ctx field ell fieldBits indexBits+1

theorem checks_result_exists (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    ∃ status, (SchoofOddTorsionChecksWork.execute ctx state valid).result=.ok status := by
  cases first : SchoofOddTorsionChecksWork.derivativeInverse ctx with
  | none => exact ⟨.squarefreeRejected,by simp only [SchoofOddTorsionChecksWork.execute,first]⟩
  | some answer =>
      cases second : SchoofOddTorsionChecksWork.cubicInverse ctx state valid with
      | none => exact ⟨.cubicRejected,by simp only [SchoofOddTorsionChecksWork.execute,first,second]⟩
      | some answer => exact ⟨.accepted,by simp only [SchoofOddTorsionChecksWork.execute,first,second]⟩

theorem after_closed (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : Bounded height width [a]) (prepared : Prepared) (generated : Generated ctx prepared)
    (state : Runtime) (valid : Valid ctx state) :
    let actual := afterConstruction ctx field ell a prepared state valid
    let q := SchoofPointTraceWork.traceQueries field.toNat ell
    actual.result=afterReference ctx field ell a prepared state valid ∧ Valid ctx actual.state ∧
      entries actual.state≤entries state+q ∧ (∀ answer, actual.result=.ok answer → Good ell answer) ∧
      actual.cost+statePotential ctx actual.state≤afterBudget ctx field ell fieldBits indexBits+
        q*queryBudget ctx (entries state+q)+statePotential ctx state := by
  let checks := SchoofOddTorsionChecksWork.execute ctx state valid
  obtain ⟨status,returned⟩ := checks_result_exists ctx state valid
  have validChecks := SchoofOddTorsionChecksWork.state_valid ctx state valid
  have growth := SchoofOddTorsionChecksWork.units_preserved ctx state valid
  have cost := SchoofOddTorsionChecksWork.complete_cost ctx state valid
  change checks.cost+statePotential ctx checks.state≤SchoofOddTorsionChecksWork.budget ctx+statePotential ctx state at cost
  have body := continuation_checked ctx wide field ell fieldBits indexBits fieldBound indexBound a aBound prepared generated status checks.state validChecks
  obtain ⟨erased,frame,count,post,work⟩ := body
  have countEq : entries checks.state=entries state := congrArg List.length growth
  rw [countEq] at count work
  simp only [afterConstruction,SchoofReachedWork.bind,returned,afterReference,Except.bind]
  refine ⟨erased,frame,count,post,?_⟩
  unfold afterBudget
  change checks.cost+(continueRun ctx field ell a prepared status checks.state).cost+1+
    statePotential ctx (continueRun ctx field ell a prepared status checks.state).state≤_
  omega

noncomputable def execute (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) : Report Runtime Value Result :=
  let prepared := initializeValues ctx a root
  let generated := initialization_contracts ctx wide a aBound root rootBound
  if prepared.accepted then
    let actual := afterConstruction ctx field ell a prepared ⟨prepared.state,[]⟩ generated.valid
    ⟨actual.result,actual.state,prepared.cost+actual.cost+4⟩
  else ⟨.ok .initializationRejected,⟨prepared.state,[]⟩,prepared.cost+4⟩

noncomputable def reference (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) : Except Value Result :=
  let prepared := initializeValues ctx a root
  let generated := initialization_contracts ctx wide a aBound root rootBound
  if prepared.accepted then afterReference ctx field ell a prepared ⟨prepared.state,[]⟩ generated.valid
  else .ok .initializationRejected

def budget (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  initialBudget ctx+afterBudget ctx field ell fieldBits indexBits+4

theorem execute_closed (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    let actual := execute ctx wide field ell a aBound root rootBound
    let q := SchoofPointTraceWork.traceQueries field.toNat ell
    actual.result=reference ctx wide field ell a aBound root rootBound ∧ Valid ctx actual.state ∧
      entries actual.state≤q ∧ (∀ answer, actual.result=.ok answer → Good ell answer) ∧
      actual.cost+statePotential ctx actual.state≤budget ctx field ell fieldBits indexBits+q*queryBudget ctx q := by
  let prepared := initializeValues ctx a root
  have generated := initialization_contracts ctx wide a aBound root rootBound
  have initial := initialization_work ctx wide a aBound root rootBound
  have aInput := (SchoofPreparedInitializationWork.literal_bounds p height width (Fact.out : Nat.Prime p).one_lt ctx.within wide a aBound).2
  have body := after_closed ctx wide field ell fieldBits indexBits fieldBound indexBound a aInput prepared generated
    ⟨prepared.state,[]⟩ generated.valid
  obtain ⟨erased,valid,growth,post,work⟩ := body
  change entries _≤0+SchoofPointTraceWork.traceQueries field.toNat ell at growth
  change _≤afterBudget ctx field ell fieldBits indexBits+
    SchoofPointTraceWork.traceQueries field.toNat ell*queryBudget ctx (0+SchoofPointTraceWork.traceQueries field.toNat ell)+
      statePotential ctx ⟨prepared.state,[]⟩ at work
  simp only [Nat.zero_add] at growth work
  change prepared.cost+statePotential ctx ⟨prepared.state,[]⟩≤ initialBudget ctx at initial
  by_cases accepted : prepared.accepted=true
  · simp only [execute,reference,show initializeValues ctx a root=prepared from rfl,ite_eq_left accepted]
    refine ⟨erased,valid,growth,post,?_⟩
    unfold budget
    omega
  · simp only [execute,reference,show initializeValues ctx a root=prepared from rfl,ite_eq_right accepted]
    refine ⟨trivial,generated.valid,by simp [entries],?_,?_⟩
    · intro answer same
      cases same
      trivial
    · unfold budget
      omega

theorem accepted_reference (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (state : Runtime) (valid : Valid ctx state)
    (squarefree : Squarefree (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])))
    (cubicUnit : IsCoprime (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])) (SchoofFixedCanonicalArrays.denote p ctx.cubic)) :
    afterReference ctx field ell a prepared state valid=
      (SchoofPreparedAttemptWork.afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)).bind
        (fun answer => .ok (.attempt answer)) := by
  simp only [afterReference,SchoofOddTorsionChecksWork.accepted_of_geometry ctx state valid squarefree cubicUnit,Except.bind,continueReference]

theorem after_failed_reduced (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : afterReference ctx field ell a prepared state valid=.error value) :
    SchoofReducedTraceOperands.ReducedValue p ctx.initial.length value := by
  obtain ⟨status,checked⟩ := checks_result_exists ctx state valid
  rw [afterReference,checked] at failed
  cases status with
  | squarefreeRejected => cases failed
  | cubicRejected => cases failed
  | accepted =>
      change (SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
        (SchoofPreparedPointReads.pointReference ctx prepared.root)).bind (fun answer => .ok (Result.attempt answer))=.error value at failed
      cases observed : SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
          (SchoofPreparedPointReads.pointReference ctx prepared.root) with
      | ok answer => rw [observed] at failed; cases failed
      | error coordinate =>
          have same : coordinate=value := Except.error.inj (by simpa only [observed,Except.bind] using failed)
          subst value
          exact SchoofReducedTraceOperands.after_failed_reduced ctx field ell a prepared _
            (SchoofReducedTraceOperands.point_reference_reduced ctx prepared.root) coordinate observed

theorem after_failed_query (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : afterReference ctx field ell a prepared state valid=.error value) : uncached ctx value=none := by
  obtain ⟨status,checked⟩ := checks_result_exists ctx state valid
  rw [afterReference,checked] at failed
  cases status with
  | squarefreeRejected => cases failed
  | cubicRejected => cases failed
  | accepted =>
      change (SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
        (SchoofPreparedPointReads.pointReference ctx prepared.root)).bind (fun answer => .ok (Result.attempt answer))=.error value at failed
      cases observed : SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
          (SchoofPreparedPointReads.pointReference ctx prepared.root) with
      | ok answer => rw [observed] at failed; cases failed
      | error coordinate =>
          have same : coordinate=value := Except.error.inj (by simpa only [observed,Except.bind] using failed)
          subst value
          exact SchoofPreparedAttemptMeaning.after_failed_query ctx field ell a prepared _ coordinate observed

theorem execute_failed_contract (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) (value : Value)
    (failed : (execute ctx wide field ell a aBound root rootBound).result=.error value) :
    SchoofReducedTraceOperands.ReducedValue p ctx.initial.length value ∧
      SchoofUnitCacheLookupWork.GoodValue p height width value ∧ uncached ctx value=none ∧
      value≠([],[]) ∧ SchoofIntBridge.sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1])≠[1] := by
  have erased := (execute_closed ctx wide field ell field.natAbs.size ell.size le_rfl le_rfl a aBound root rootBound).1.symm.trans failed
  let prepared := initializeValues ctx a root
  let generated := initialization_contracts ctx wide a aBound root rootBound
  change (if prepared.accepted then afterReference ctx field ell a prepared ⟨prepared.state,[]⟩ generated.valid
    else .ok .initializationRejected)=.error value at erased
  split at erased
  · have reduced := after_failed_reduced ctx field ell a prepared ⟨prepared.state,[]⟩ generated.valid value erased
    have query := after_failed_query ctx field ell a prepared ⟨prepared.state,[]⟩ generated.valid value erased
    refine ⟨reduced,SchoofReducedTraceOperands.reduced_good ctx value reduced,query,?_,?_⟩
    · intro zero
      simp only [uncached,zero,↓reduceIte] at query
      cases query
    · intro unit
      unfold uncached at query
      rw [unit] at query
      split at query <;> simp_all only [↓reduceIte,reduceCtorEq]
  · cases erased

theorem reference_with_geometry (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw)
    (squarefree : Squarefree (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])))
    (cubicUnit : IsCoprime (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])) (SchoofFixedCanonicalArrays.denote p ctx.cubic)) :
    reference ctx wide field ell a aBound root rootBound=
      (SchoofPreparedAttemptWork.reference ctx field ell a root).bind (fun answer => .ok (Result.attempt answer)) := by
  let prepared := initializeValues ctx a root
  have accepted : prepared.accepted=true :=
    (SchoofConstructedPointAttempt.initialization_guard_iff ctx a root).mpr (Or.inr rootLaw)
  simp only [reference,SchoofPreparedAttemptWork.reference,
    show initializeValues ctx a root=prepared from rfl,ite_eq_left accepted]
  exact accepted_reference ctx field ell a prepared ⟨prepared.state,[]⟩
    (initialization_contracts ctx wide a aBound root rootBound).valid squarefree cubicUnit

end Cryptopals.SchoofVerifiedInitialAttemptWork
