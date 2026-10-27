import SchoofDerivativeWork
import SchoofReducedTraceOperands

set_option autoImplicit false

/-! Actual one-time odd-torsion prechecks. The derivative inverse precedes
the cubic read/inverse. Rejection keeps all reached work, and a lazy cubic
fill is charged through the existing state potential. No successful check
or supplied inverse is an execution premise. -/
namespace Cryptopals.SchoofOddTorsionChecksWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPointRuntime
open SchoofReducedTraceOperands SchoofReachedWork

abbrev Value := SchoofPairProductWork.Value

inductive Status where
  | squarefreeRejected
  | cubicRejected
  | accepted
  deriving DecidableEq

variable {p height width : Nat} [Fact (Nat.Prime p)]

def derivative (ctx : Context p height width) : List Int :=
  SchoofDerivativeWork.result p (ctx.initial++[1])

noncomputable def derivativeInverse (ctx : Context p height width) : Option (List Int) :=
  SchoofNormInverseWork.result ctx.csharp p ctx.initial (derivative ctx) ctx.initialValid ctx.positive
    (SchoofDerivativeWork.result_canonical p (ctx.initial++[1]))

noncomputable def derivativeInverseCost (ctx : Context p height width) : Nat :=
  SchoofNormInverseWork.cost ctx.csharp p ctx.initial (derivative ctx) ctx.initialValid ctx.positive
    (SchoofDerivativeWork.result_canonical p (ctx.initial++[1]))

def loaded (ctx : Context p height width) (state : Runtime) : SchoofPairNormWork.Call :=
  load ctx.csharp p ctx.initial ctx.cubic state.arithmetic

noncomputable def cubicInverse (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) : Option (List Int) :=
  SchoofNormInverseWork.result ctx.csharp p ctx.initial (loaded ctx state).value ctx.initialValid ctx.positive
    (load_canonical ctx.csharp p ctx.initial ctx.cubic state.arithmetic valid.2.1)

noncomputable def cubicInverseCost (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) : Nat :=
  SchoofNormInverseWork.cost ctx.csharp p ctx.initial (loaded ctx state).value ctx.initialValid ctx.positive
    (load_canonical ctx.csharp p ctx.initial ctx.cubic state.arithmetic valid.2.1)

noncomputable def execute (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) : Report Runtime Value Status :=
  let before := SchoofDerivativeWork.cost p (ctx.initial++[1])+derivativeInverseCost ctx+8
  match derivativeInverse ctx with
  | none => ⟨.ok .squarefreeRejected,state,before⟩
  | some _ =>
      let next := ⟨(loaded ctx state).state,state.units⟩
      let reached := before+(loaded ctx state).cost+cubicInverseCost ctx state valid+8
      match cubicInverse ctx state valid with
      | none => ⟨.ok .cubicRejected,next,reached⟩
      | some _ => ⟨.ok .accepted,next,reached⟩

def budget (ctx : Context p height width) : Nat :=
  SchoofDerivativeWork.budget height ctx.initial.length.size ctx.initial.length+
    2*SchoofNormInverseWork.budget height ctx.initial.length+18

omit [Fact (Nat.Prime p)] in
theorem derivative_reduced (ctx : Context p height width) : ReducedArray p ctx.initial.length (derivative ctx) := by
  refine ⟨SchoofDerivativeWork.result_canonical p (ctx.initial++[1]),?_⟩
  have length := SchoofDerivativeWork.result_length p (ctx.initial++[1])
  rw [List.length_append,List.length_singleton,Nat.add_sub_cancel] at length
  exact length

theorem loaded_reduced (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    ReducedArray p ctx.initial.length (loaded ctx state).value := by
  rw [show (loaded ctx state).value=manual p ctx.initial ctx.cubic from
    load_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid state.arithmetic valid.2.1]
  exact reduction_reduced ctx.initial ctx.cubic

theorem loaded_valid (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx ⟨(loaded ctx state).state,state.units⟩ := by
  have bounded := load_bounded ctx.csharp p height width (Fact.out : Nat.Prime p).pos ctx.within
    ctx.initial ctx.cubic ctx.degreeBound ctx.cubicBound state.arithmetic valid.1
  exact ⟨bounded.2,load_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid state.arithmetic valid.2.1,valid.2.2⟩

theorem state_valid (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (execute ctx state valid).state := by
  cases first : derivativeInverse ctx with
  | none => simpa only [execute,first] using valid
  | some answer =>
      cases second : cubicInverse ctx state valid <;> simpa only [execute,first,second] using loaded_valid ctx state valid

theorem units_preserved (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx state valid).state.units=state.units := by
  cases first : derivativeInverse ctx with
  | none => simp only [execute,first]
  | some answer => cases second : cubicInverse ctx state valid <;> simp only [execute,first,second]

theorem rejected_squarefree_state (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state)
    (rejected : derivativeInverse ctx=none) :
    (execute ctx state valid).state=state ∧ (execute ctx state valid).result=.ok .squarefreeRejected := by
  simp only [execute,rejected,and_self]

theorem acceptance_some_iff (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx state valid).result=.ok .accepted ↔ (derivativeInverse ctx).isSome ∧ (cubicInverse ctx state valid).isSome := by
  cases first : derivativeInverse ctx with
  | none => simp [execute,first]
  | some answer =>
      cases second : cubicInverse ctx state valid <;> simp [execute,first,second]

theorem acceptance_iff (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx state valid).result=.ok .accepted ↔
      sourceMonicGcd p (derivative ctx) (ctx.initial++[1])=[1] ∧
        sourceMonicGcd p (manual p ctx.initial ctx.cubic) (ctx.initial++[1])=[1] := by
  rw [acceptance_some_iff]
  have first := SchoofNormInverseWork.result_isSome_iff_unit ctx.csharp p ctx.initial (derivative ctx)
    ctx.initialValid ctx.positive (SchoofDerivativeWork.result_canonical p (ctx.initial++[1]))
  have second := SchoofNormInverseWork.result_isSome_iff_unit ctx.csharp p ctx.initial (loaded ctx state).value
    ctx.initialValid ctx.positive (load_canonical ctx.csharp p ctx.initial ctx.cubic state.arithmetic valid.2.1)
  change (derivativeInverse ctx).isSome ↔ _ at first
  change (cubicInverse ctx state valid).isSome ↔ _ at second
  rw [first,second,show (loaded ctx state).value=manual p ctx.initial ctx.cubic from
    load_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid state.arithmetic valid.2.1]

theorem complete_cost (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx state valid).cost+statePotential ctx (execute ctx state valid).state≤budget ctx+statePotential ctx state := by
  have normalized := SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt ctx.initial ctx.initialValid
  have modulusBound := canonical_bounded p height (ctx.initial++[1]).length ctx.within (ctx.initial++[1])
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ normalized) le_rfl
  have derivativeWork := SchoofDerivativeWork.monic_cost_bound p height ctx.within ctx.initial modulusBound.2
  have firstWork := SchoofNormInverseWork.cost_bound ctx.csharp p ctx.initial (derivative ctx) ctx.initialValid ctx.positive
    (SchoofDerivativeWork.result_canonical p (ctx.initial++[1])) height ctx.within (derivative_reduced ctx).2
  have secondWork := SchoofNormInverseWork.cost_bound ctx.csharp p ctx.initial (loaded ctx state).value ctx.initialValid ctx.positive
    (load_canonical ctx.csharp p ctx.initial ctx.cubic state.arithmetic valid.2.1) height ctx.within (loaded_reduced ctx state valid).2
  have cubicWork := load_potential ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic
    ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega) ctx.cubicBound state.arithmetic valid.1
  change derivativeInverseCost ctx≤SchoofNormInverseWork.budget height ctx.initial.length at firstWork
  change cubicInverseCost ctx state valid≤SchoofNormInverseWork.budget height ctx.initial.length at secondWork
  cases first : derivativeInverse ctx with
  | none =>
      simp only [execute,first,statePotential]
      unfold budget
      omega
  | some answer =>
      cases second : cubicInverse ctx state valid <;> simp only [execute,first,second,statePotential]
      all_goals
        change (loaded ctx state).cost+potential height ctx.initial.length width (loaded ctx state).state≤
          2+potential height ctx.initial.length width state.arithmetic at cubicWork
        unfold budget
        omega

theorem cubic_unit_of_coprime (ctx : Context p height width)
    (coprime : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    sourceMonicGcd p (manual p ctx.initial ctx.cubic) (ctx.initial++[1])=[1] := by
  apply sourceMonicGcd_eq_one_of_gcd_isUnit
  apply EuclideanDomain.gcd_isUnit_iff.mpr
  change IsCoprime (denote p (ctx.initial++[1])) (denote p (manual p ctx.initial ctx.cubic))
  rw [show denote p (manual p ctx.initial ctx.cubic)=denote p ctx.cubic%ₘdenote p (ctx.initial++[1]) from
    SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial ctx.cubic ctx.initialValid]
  obtain ⟨left,right,certificate⟩ := coprime
  refine ⟨left+right*(denote p ctx.cubic/ₘdenote p (ctx.initial++[1])),right,?_⟩
  rw [modByMonic_eq_sub_mul_div]
  calc
    _ = left*denote p (ctx.initial++[1])+right*denote p ctx.cubic := by ring
    _ = 1 := certificate

theorem accepted_of_geometry (ctx : Context p height width) (state : Runtime) (valid : Valid ctx state)
    (squarefree : Squarefree (denote p (ctx.initial++[1])))
    (cubicUnit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    (execute ctx state valid).result=.ok .accepted := by
  apply (acceptance_iff ctx state valid).mpr
  refine ⟨?_,cubic_unit_of_coprime ctx cubicUnit⟩
  have checked := SchoofDerivativeCheck.squarefree_derivative_source_gcd p ctx.initial squarefree
  have same : normalizeFieldArray p (SchoofIntegerCertificate.integerDerivative p (ctx.initial++[1]))=derivative ctx := by
    rw [← SchoofDerivativeWork.result_exact,SchoofDerivativeWork.result_canonical]
    rfl
  rw [same] at checked
  exact checked

end Cryptopals.SchoofOddTorsionChecksWork
