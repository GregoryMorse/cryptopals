import SchoofSignRootValidation

set_option autoImplicit false

/-! Both sign children use the same raw parent modulus but are separately
normalized and initialized. Room for its trailing monic coefficient is
derived from generated constructors, and remains valid after every child. -/
namespace Cryptopals.SchoofSignChildConstruction

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SchoofSignedProductWork
open SchoofPointRuntime SchoofReducedTraceOperands SchoofFactorChildConstruction

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem generated_room (csharp : Bool) (within : p<2^height) (original cubic : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (cubicBound : Bounded height width cubic) :
    (SchoofPreparedStartContracts.context csharp within original cubic lead nonzero positive originalBound cubicBound).initial.length+1≤width := by
  change (SchoofModulusConstructionWork.low p original lead nonzero).length+1≤width
  rw [SchoofModulusConstructionWork.low_length]
  have := originalBound.1
  simpa only [List.length_append,List.length_singleton] using this

noncomputable def modulusInput (ctx : Context p height width) (room : ctx.initial.length+1≤width) : Input p height width where
  values := ctx.initial++[1]
  canonical := SchoofSplitGcdPrefix.parentCanonical ctx
  long := by have := ctx.positive; simp only [List.length_append,List.length_singleton]; omega
  bounded := canonical_bounded p height width ctx.within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (SchoofSplitGcdPrefix.parentCanonical ctx))
    (by simpa only [List.length_append,List.length_singleton] using room)

theorem child_room (ctx : Context p height width) (raw : Input p height width) :
    (childContext ctx raw).initial.length+1≤width := by
  rw [child_degree]
  have := raw.long
  have := raw.bounded.1
  omega

theorem same_initial (ctx : Context p height width) (room : ctx.initial.length+1≤width) :
    (childContext ctx (modulusInput ctx room)).initial=ctx.initial := by
  let raw := modulusInput ctx room
  have leading : inputLead raw=1 := by simp [raw,inputLead,modulusInput]
  have law := SchoofReferenceProductWork.inverse_law p (inputLead raw) (input_lead_nonzero raw)
  conv_lhs at law => lhs; rw [leading,Int.cast_one]
  rw [one_mul] at law
  have polynomial := normalized_polynomial ctx raw
  rw [law,map_one,mul_one] at polynomial
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rw [SchoofSplitGcdPrefix.parentCanonical (childContext ctx raw),raw.canonical] at arrays
  change (childContext ctx raw).initial++[1]=ctx.initial++[1] at arrays
  exact List.append_cancel_right arrays

noncomputable def selected (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) : List Int :=
  (SchoofSignRootValidation.execute ctx value reduced unit state).root

noncomputable def opposite (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) : List Int :=
  (SchoofSignRootValidation.execute ctx value reduced unit state).opposite

theorem root_bounds (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    Bounded height width (selected ctx value reduced unit state) ∧ Bounded height width (opposite ctx value reduced unit state) := by
  unfold selected opposite
  rw [(SchoofSignRootValidation.fields ctx value reduced unit state).1,(SchoofSignRootValidation.fields ctx value reduced unit state).2,
    SchoofSelectedRootWork.root_exact ctx value reduced unit state valid,SchoofSelectedRootWork.opposite_exact ctx value reduced unit state valid]
  exact SchoofSelectedRootArrays.roots_bounded ctx value reduced unit

theorem root_laws (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state)
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) :
    SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic (selected ctx value reduced unit state) ∧
      SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic (opposite ctx value reduced unit state) := by
  unfold selected opposite
  rw [(SchoofSignRootValidation.fields ctx value reduced unit state).1,(SchoofSignRootValidation.fields ctx value reduced unit state).2,
    SchoofSelectedRootWork.root_exact ctx value reduced unit state valid,SchoofSelectedRootWork.opposite_exact ctx value reduced unit state valid]
  exact ⟨SchoofSelectedRootArrays.root_curve ctx value reduced unit empty,SchoofSelectedRootArrays.opposite_curve ctx value reduced unit empty⟩

theorem both_generated (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state)
    (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height) :
    SchoofPreparedStartContracts.Generated (childContext ctx (modulusInput ctx room))
      (prepared ctx (modulusInput ctx room) a (some (selected ctx value reduced unit state))) ∧
    SchoofPreparedStartContracts.Generated (childContext ctx (modulusInput ctx room))
      (prepared ctx (modulusInput ctx room) a (some (opposite ctx value reduced unit state))) := by
  have bounds := root_bounds ctx value reduced unit state valid
  constructor
  · exact prepared_generated ctx _ wide a aBound _ (by intro stored same; cases same; exact bounds.1)
  · exact prepared_generated ctx _ wide a aBound _ (by intro stored same; cases same; exact bounds.2)

theorem both_accept (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state)
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) (a : Int) :
    (prepared ctx (modulusInput ctx room) a (some (selected ctx value reduced unit state))).accepted=true ∧
      (prepared ctx (modulusInput ctx room) a (some (opposite ctx value reduced unit state))).accepted=true := by
  have laws := root_laws ctx value reduced unit state valid empty
  have divides : denote p (modulusInput ctx room).values∣denote p (ctx.initial++[1]) := dvd_refl _
  constructor
  · exact prepared_acceptance ctx (modulusInput ctx room) divides a (some (selected ctx value reduced unit state))
      (by intro stored same; cases same; exact laws.1)
  · exact prepared_acceptance ctx (modulusInput ctx room) divides a (some (opposite ctx value reduced unit state))
      (by intro stored same; cases same; exact laws.2)

noncomputable def cost (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (a : Int) : Nat :=
  SchoofFactorChildConstruction.cost ctx (modulusInput ctx room) a (some (selected ctx value reduced unit state))+
    SchoofFactorChildConstruction.cost ctx (modulusInput ctx room) a (some (opposite ctx value reduced unit state))+8

noncomputable def budget (ctx : Context p height width) (room : ctx.initial.length+1≤width) : Nat :=
  2*SchoofFactorChildConstruction.budget ctx (modulusInput ctx room)+8

theorem complete_cost (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state)
    (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height) :
    cost ctx room value reduced unit state a+
      SchoofCubicCacheWork.potential height (childContext ctx (modulusInput ctx room)).initial.length width
        (prepared ctx (modulusInput ctx room) a (some (selected ctx value reduced unit state))).state+
      SchoofCubicCacheWork.potential height (childContext ctx (modulusInput ctx room)).initial.length width
        (prepared ctx (modulusInput ctx room) a (some (opposite ctx value reduced unit state))).state≤budget ctx room := by
  have bounds := root_bounds ctx value reduced unit state valid
  have left := SchoofFactorChildConstruction.complete_cost ctx (modulusInput ctx room) wide a aBound
    (some (selected ctx value reduced unit state)) (by intro stored same; cases same; exact bounds.1)
  have right := SchoofFactorChildConstruction.complete_cost ctx (modulusInput ctx room) wide a aBound
    (some (opposite ctx value reduced unit state)) (by intro stored same; cases same; exact bounds.2)
  unfold cost budget
  omega

theorem child_geometric_valid (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (original : Polynomial (ZMod p)) (parent : SchoofComponentInvariant.Valid original (denote p ctx.cubic) ⟨denote p (ctx.initial++[1]),none⟩)
    (root : List Int) (law : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic root) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      ⟨denote p ((childContext ctx (modulusInput ctx room)).initial++[1]),some (denote p root)⟩ := by
  rw [same_initial]
  refine ⟨parent.monic,parent.positive,parent.divides,?_⟩
  intro stored same
  have equal := Option.some.inj same
  rw [← equal]
  apply (modByMonic_eq_zero_iff_dvd parent.monic).mp
  rw [sub_modByMonic,show denote p root^2%ₘdenote p (ctx.initial++[1])=denote p ctx.cubic%ₘdenote p (ctx.initial++[1]) from law,sub_self]

theorem degree_sign_mass (ctx : Context p height width) (room : ctx.initial.length+1≤width) :
    (childContext ctx (modulusInput ctx room)).initial.length+
      (childContext ctx (modulusInput ctx room)).initial.length=2*ctx.initial.length := by rw [same_initial]; omega

end Cryptopals.SchoofSignChildConstruction
