import SchoofCoefficientGcdWork

set_option autoImplicit false

/-! The sign branch computes its checked polynomial inverse. Unit gcd is
the actual branch condition; it implies a returned inverse and its exact
certificate, canonical shape and work, rather than assuming a candidate. -/
namespace Cryptopals.SchoofComputedSignInverse

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofPointRuntime SchoofReducedTraceOperands

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def result (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) : Option (List Int) :=
  SchoofNormInverseWork.result ctx.csharp p ctx.initial value.2 ctx.initialValid ctx.positive reduced.2.1

theorem returned_exists (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : ∃ inverse, result ctx value reduced=some inverse := by
  have some := (SchoofNormInverseWork.result_isSome_iff_unit ctx.csharp p ctx.initial value.2 ctx.initialValid ctx.positive reduced.2.1).mpr unit
  change (result ctx value reduced).isSome at some
  cases found : result ctx value reduced with
  | none => rw [found] at some; cases some
  | some inverse => exact ⟨inverse,rfl⟩

noncomputable def inverse (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : List Int := (returned_exists ctx value reduced unit).choose

theorem inverse_computed (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : result ctx value reduced=some (inverse ctx value reduced unit) :=
  (returned_exists ctx value reduced unit).choose_spec

theorem inverse_reduced (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : ReducedArray p ctx.initial.length (inverse ctx value reduced unit) :=
  SchoofNormInverseWork.returned_shape ctx.csharp p ctx.initial value.2 ctx.initialValid ctx.positive reduced.2.1 _
    (inverse_computed ctx value reduced unit)

theorem inverse_bounded (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : Bounded height width (inverse ctx value reduced unit) :=
  canonical_bounded p height width ctx.within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (inverse_reduced ctx value reduced unit).1)
    ((inverse_reduced ctx value reduced unit).2.trans ctx.degreeBound)

theorem inverse_certificate (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) :
    ∃ quotient : Polynomial (ZMod p), denote p value.2*denote p (inverse ctx value reduced unit)=denote p (ctx.initial++[1])*quotient+1 :=
  SchoofNormInverseWork.returned_certificate ctx.csharp p ctx.initial value.2 ctx.initialValid ctx.positive reduced.2.1 _
    (inverse_computed ctx value reduced unit)

noncomputable def cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) : Nat :=
  SchoofNormInverseWork.cost ctx.csharp p ctx.initial value.2 ctx.initialValid ctx.positive reduced.2.1

theorem inverse_remainder_one (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) :
    (sourceDivisionResult p ctx.initial (multiplyIntegerLoops p value.2 (inverse ctx value reduced unit)) 1 1 (by simp)).2=[1] :=
  SchoofInverseBridge.source_inverse_remainder_one p ctx.initial value.2 _ ctx.positive (inverse_certificate ctx value reduced unit)

theorem complete_cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) :
    cost ctx value reduced≤SchoofNormInverseWork.budget height ctx.initial.length :=
  SchoofNormInverseWork.cost_bound ctx.csharp p ctx.initial value.2 ctx.initialValid ctx.positive reduced.2.1 height ctx.within reduced.2.2

end Cryptopals.SchoofComputedSignInverse
