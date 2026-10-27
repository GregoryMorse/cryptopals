import SchoofCoefficientGcdWork

set_option autoImplicit false

/-! Every reached whole-norm failure enters an unsigned component and its
second gcd selects either proper factors or the inverse/sign branch.
Squarefreeness excludes both literal nilpotent rejection paths. -/
namespace Cryptopals.SchoofWholeNormRefinement

open SchoofIntBridge SchoofFixedCanonicalArrays SchoofPointRuntime
open SchoofReducedTraceOperands

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem norm_empty (ctx : Context p height width) (value : Value) (state : Runtime) (valid : Valid ctx state)
    (whole : (SchoofSplitGcdPrefix.execute ctx value state).kind=.whole) :
    SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[] := by
  have empty := SchoofSplitGcdPrefix.whole_norm_empty ctx value state whole
  rw [(SchoofSplitGcdPrefix.fields ctx value state).1] at empty
  change (SchoofPairNormWork.step ctx.csharp p ctx.initial ctx.cubic value state.arithmetic).value=[] at empty
  rw [SchoofPairNormWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value state.arithmetic valid.2.1] at empty
  exact empty

theorem root_none (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (root : Option (List Int)) (projected : ∀ raw, root=some raw → SchoofSignedTraceOperands.Constant value)
    (squarefree : Squarefree (denote p (ctx.initial++[1]))) (state : Runtime) (valid : Valid ctx state)
    (failed : uncached ctx value=none) (whole : (SchoofSplitGcdPrefix.execute ctx value state).kind=.whole) : root=none := by
  cases root with
  | none => rfl
  | some raw =>
      exact False.elim (SchoofSignedSplitRefinement.signed_norm_nonempty ctx value reduced (projected raw rfl)
        (SchoofSignedSplitRefinement.failed_details ctx value failed).1 squarefree (norm_empty ctx value state valid whole))

theorem y_gcd_not_whole (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (squarefree : Squarefree (denote p (ctx.initial++[1])))
    (nonzero : value≠([],[])) (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) :
    sourceMonicGcd p value.2 (ctx.initial++[1])≠ctx.initial++[1] := by
  intro whole
  have pair := SchoofIntegerCertificate.zero_norm_whole_y_forces_zero_pair p (ctx.initial++[1]) value.1 value.2 ctx.cubic
    (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (SchoofSplitGcdPrefix.parentCanonical ctx) reduced.1.1 reduced.2.1
    (SchoofNormQuotientModel.modulus_monic ctx) squarefree
    (by have := reduced.1.2; simp only [List.length_append,List.length_singleton]; omega)
    (by have := reduced.2.2; simp only [List.length_append,List.length_singleton]; omega)
    (SchoofNormQuotientModel.norm_polynomial ctx value) empty whole
  exact nonzero (Prod.ext pair.1 pair.2)

theorem y_gcd_not_nilpotent (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (squarefree : Squarefree (denote p (ctx.initial++[1]))) (nonzero : value≠([],[]))
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) (state : Runtime) :
    (SchoofCoefficientGcdWork.execute ctx value reduced state).kind≠.nilpotentRejected := by
  intro rejected
  unfold SchoofCoefficientGcdWork.execute at rejected
  dsimp only at rejected
  split at rejected
  · cases rejected
  · split at rejected
    · rename_i whole
      rw [SchoofCoefficientGcdWork.common_exact] at whole
      exact y_gcd_not_whole ctx value reduced squarefree nonzero empty whole
    · cases rejected

theorem coefficient_cases (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (squarefree : Squarefree (denote p (ctx.initial++[1]))) (state : Runtime) (valid : Valid ctx state)
    (failed : uncached ctx value=none) (whole : (SchoofSplitGcdPrefix.execute ctx value state).kind=.whole) :
    sourceMonicGcd p value.2 (ctx.initial++[1])=[1] ∨
      (sourceMonicGcd p value.2 (ctx.initial++[1])≠[1] ∧ sourceMonicGcd p value.2 (ctx.initial++[1])≠ctx.initial++[1]) := by
  by_cases unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]
  · exact Or.inl unit
  · exact Or.inr ⟨unit,y_gcd_not_whole ctx value reduced squarefree
      (SchoofSignedSplitRefinement.failed_details ctx value failed).1 (norm_empty ctx value state valid whole)⟩

theorem prefix_and_second_cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (state : Runtime) (valid : Valid ctx state) :
    let first := SchoofSplitGcdPrefix.execute ctx value state
    let second := SchoofCoefficientGcdWork.execute ctx value reduced first.state
    first.cost+second.cost+14+statePotential ctx second.state≤
      SchoofSplitGcdPrefix.budget ctx+SchoofCoefficientGcdWork.budget ctx+14+statePotential ctx state := by
  have first := SchoofSplitGcdPrefix.complete_cost ctx value (reduced_good ctx value reduced) state valid
  have second := SchoofCoefficientGcdWork.complete_cost ctx value reduced (SchoofSplitGcdPrefix.execute ctx value state).state
  dsimp only
  rw [SchoofCoefficientGcdWork.state_preserved]
  omega

end Cryptopals.SchoofWholeNormRefinement
