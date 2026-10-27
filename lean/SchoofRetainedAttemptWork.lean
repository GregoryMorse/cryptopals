import SchoofReducedTraceOperands
import SchoofSignedTraceOperands

set_option autoImplicit false

/-! A recursive visit starts with the already constructed child's stored
values and arithmetic cache. It does not reconstruct or initialize that
child. The reference erasure, failed payload and complete reached work
hold from every valid retained runtime, including a nonempty unit cache. -/
namespace Cryptopals.SchoofRetainedAttemptWork

open SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedStartContracts
open SchoofPreparedAttemptWork SchoofReducedTraceOperands SchoofReachedWork
open SchoofUnitCacheLookupWork
open SchoofIntBridge SchoofSignedProductWork SchoofPointScheduleBounds

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Inputs (ctx : Context p height width) where
  wide : 2≤width
  field : Int
  ell : Nat
  fieldBits : Nat
  indexBits : Nat
  fieldBound : field.natAbs.size≤fieldBits
  indexBound : ell.size≤ indexBits
  a : Int
  aBound : Bounded height width [a]

def queries (ctx : Context p height width) (input : Inputs ctx) : Nat :=
  SchoofPointTraceWork.traceQueries input.field.toNat input.ell

def arithmeticBudget (ctx : Context p height width) (input : Inputs ctx) : Nat :=
  readBudget ctx input.field input.ell input.fieldBits input.indexBits

noncomputable def run (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared) : Run Runtime Value Result :=
  afterRead ctx input.field input.ell input.a prepared

noncomputable def reference (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared) : Except Value Result :=
  afterReference ctx input.field input.ell input.a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)

theorem checked (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) :
    Checked ctx (queries ctx input) (arithmeticBudget ctx input)
      (run ctx input prepared) (reference ctx input prepared) (ResultGood input.ell) :=
  after_read_checked ctx input.wide input.field input.ell input.fieldBits input.indexBits
    input.fieldBound input.indexBound input.a input.aBound prepared generated

theorem erasure (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    (run ctx input prepared state).result=reference ctx input prepared :=
  (checked ctx input prepared generated state valid).1

theorem state_valid (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (run ctx input prepared state).state :=
  (checked ctx input prepared generated state valid).2.1

theorem query_growth (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    entries (run ctx input prepared state).state≤entries state+queries ctx input :=
  (checked ctx input prepared generated state valid).2.2.1

theorem returned_good (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state)
    (answer : Result) (returned : (run ctx input prepared state).result=.ok answer) : ResultGood input.ell answer :=
  (checked ctx input prepared generated state valid).2.2.2.1 answer returned

theorem complete_cost (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    (run ctx input prepared state).cost+statePotential ctx (run ctx input prepared state).state≤
      arithmeticBudget ctx input+queries ctx input*queryBudget ctx (entries state+queries ctx input)+statePotential ctx state :=
  (checked ctx input prepared generated state valid).2.2.2.2

theorem failed_reduced (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (run ctx input prepared state).result=.error value) : ReducedValue p ctx.initial.length value := by
  have erased := (erasure ctx input prepared generated state valid).symm.trans failed
  exact after_failed_reduced ctx input.field input.ell input.a prepared _
    (point_reference_reduced ctx prepared.root) value erased

theorem failed_good (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (run ctx input prepared state).result=.error value) : GoodValue p height width value :=
  reduced_good ctx value (failed_reduced ctx input prepared generated state valid value failed)

theorem failed_query (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (run ctx input prepared state).result=.error value) : uncached ctx value=none :=
  SchoofPreparedAttemptMeaning.after_failed_query ctx input.field input.ell input.a prepared _ value
    ((erasure ctx input prepared generated state valid).symm.trans failed)

theorem failed_nonunit (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (run ctx input prepared state).result=.error value) :
    value≠([],[]) ∧ sourceMonicGcd p
      (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1])≠[1] := by
  have query := failed_query ctx input prepared generated state valid value failed
  constructor
  · intro zero
    simp only [uncached,zero,↓reduceIte] at query
    cases query
  · intro unit
    unfold uncached at query
    rw [unit] at query
    split at query <;> simp_all only [↓reduceIte,reduceCtorEq]

theorem signed_failed_constant (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (raw : List Int) (signed : prepared.root=some raw)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (run ctx input prepared state).result=.error value) : SchoofSignedTraceOperands.Constant value :=
  SchoofSignedTraceOperands.read_failed_constant ctx input.wide input.field input.ell input.fieldBits input.indexBits
    input.fieldBound input.indexBound input.a input.aBound prepared generated raw signed state valid value failed

def freshBudget (ctx : Context p height width) (input : Inputs ctx) : Nat :=
  arithmeticBudget ctx input+queries ctx input*queryBudget ctx (queries ctx input)

theorem fresh_complete_cost (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) :
    (run ctx input prepared ⟨prepared.state,[]⟩).cost+
        statePotential ctx (run ctx input prepared ⟨prepared.state,[]⟩).state≤
      freshBudget ctx input+SchoofCubicCacheWork.potential height ctx.initial.length width prepared.state := by
  simpa only [freshBudget,entries,List.length_nil,Nat.zero_add,statePotential] using
    complete_cost ctx input prepared generated ⟨prepared.state,[]⟩ generated.valid

end Cryptopals.SchoofRetainedAttemptWork
