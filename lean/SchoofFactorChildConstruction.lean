import SchoofFactorValidationWork

set_option autoImplicit false

/-! Actual proper-factor child constructors. Raw moduli and retained roots
use the global input width, even when a child has smaller degree. Each
child pays its own manual normalization and eager/lazy initialization;
neither constructor is deferred until its recursive trace is visited. -/
namespace Cryptopals.SchoofFactorChildConstruction

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofPointRuntime
open SchoofPreparedStartContracts SchoofComputedFactor

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Input (p height width : Nat) where
  values : List Int
  canonical : normalizeFieldArray p values=values
  long : 1<values.length
  bounded : Bounded height width values

omit [Fact (Nat.Prime p)] in
theorem input_nonempty (raw : Input p height width) : raw.values≠[] := by
  intro empty; have := raw.long; simp only [empty,List.length_nil] at this; omega

noncomputable def inputLead (raw : Input p height width) : Int := raw.values.getLast (input_nonempty raw)

omit [Fact (Nat.Prime p)] in
theorem input_encoding (raw : Input p height width) : raw.values.dropLast++[inputLead raw]=raw.values :=
  List.dropLast_append_getLast (input_nonempty raw)

theorem input_lead_nonzero (raw : Input p height width) : (inputLead raw : ZMod p)≠0 := by
  have nonzero := normalizeFieldArray_lead_nonzero p raw.values (by rw [raw.canonical]; exact input_nonempty raw)
  simpa only [raw.canonical,inputLead] using nonzero

noncomputable def childContext (ctx : Context p height width) (raw : Input p height width) : Context p height width :=
  context ctx.csharp ctx.within raw.values.dropLast ctx.cubic (inputLead raw) (input_lead_nonzero raw)
    (by have := raw.long; simp only [List.length_dropLast]; omega)
    (by rw [input_encoding]; exact raw.bounded) ctx.cubicBound

theorem child_degree (ctx : Context p height width) (raw : Input p height width) :
    (childContext ctx raw).initial.length=raw.values.length-1 := by
  change (SchoofModulusConstructionWork.low p raw.values.dropLast (inputLead raw) (input_lead_nonzero raw)).length=_
  rw [SchoofModulusConstructionWork.low_length,List.length_dropLast]

theorem normalized_polynomial (ctx : Context p height width) (raw : Input p height width) :
    denote p ((childContext ctx raw).initial++[1])=
      denote p raw.values*C (SchoofReferenceProductWork.inverse p (inputLead raw) (input_lead_nonzero raw) : ZMod p) := by
  have scaled := normalized_polynomial_is_scaled p (raw.values.dropLast++[inputLead raw])
    (SchoofReferenceProductWork.inverse p (inputLead raw) (input_lead_nonzero raw))
  rw [SchoofModulusConstructionWork.scaled_monic_encoding p raw.values.dropLast (inputLead raw) _
    (SchoofReferenceProductWork.inverse_law p _ _)] at scaled
  rw [input_encoding] at scaled
  exact scaled

theorem child_divides_parent (ctx : Context p height width) (raw : Input p height width)
    (divides : denote p raw.values∣denote p (ctx.initial++[1])) :
    denote p ((childContext ctx raw).initial++[1])∣denote p (ctx.initial++[1]) := by
  obtain ⟨other,product⟩ := divides
  refine ⟨C (inputLead raw : ZMod p)*other,?_⟩
  rw [normalized_polynomial]
  have inverse := SchoofReferenceProductWork.inverse_law p (inputLead raw) (input_lead_nonzero raw)
  calc
    denote p (ctx.initial++[1])=denote p raw.values*other := product
    _ = denote p raw.values*(C (inputLead raw : ZMod p)*
        C (SchoofReferenceProductWork.inverse p (inputLead raw) (input_lead_nonzero raw) : ZMod p))*other := by
      rw [← map_mul,inverse,map_one,_root_.mul_one]
    _ = _ := by ring

theorem root_law_inherited (ctx : Context p height width) (raw : Input p height width)
    (divides : denote p raw.values∣denote p (ctx.initial++[1])) (root : List Int)
    (law : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic root) :
    SchoofConstructedFrobeniusWork.RootLaw p (childContext ctx raw).initial ctx.cubic root := by
  have parentZero : (denote p root^2-denote p ctx.cubic)%ₘdenote p (ctx.initial++[1])=0 := by
    rw [sub_modByMonic,show denote p root^2%ₘdenote p (ctx.initial++[1])=
      denote p ctx.cubic%ₘdenote p (ctx.initial++[1]) from law,sub_self]
  have parentDvd := (modByMonic_eq_zero_iff_dvd (SchoofNormQuotientModel.modulus_monic ctx)).mp parentZero
  have childDvd := (child_divides_parent ctx raw divides).trans parentDvd
  have childZero := (modByMonic_eq_zero_iff_dvd (SchoofNormQuotientModel.modulus_monic (childContext ctx raw))).mpr childDvd
  rw [sub_modByMonic] at childZero
  exact sub_eq_zero.mp childZero

noncomputable def prepared (ctx : Context p height width) (raw : Input p height width) (a : Int) (root : Option (List Int)) :
    SchoofPreparedInitializationWork.Prepared := initializeValues (childContext ctx raw) a root

theorem prepared_generated (ctx : Context p height width) (raw : Input p height width) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    Generated (childContext ctx raw) (prepared ctx raw a root) :=
  initialization_contracts (childContext ctx raw) wide a aBound root rootBound

theorem prepared_acceptance (ctx : Context p height width) (raw : Input p height width)
    (divides : denote p raw.values∣denote p (ctx.initial++[1])) (a : Int) (root : Option (List Int))
    (rootLaw : ∀ stored, root=some stored → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic stored) :
    (prepared ctx raw a root).accepted=true := by
  apply (SchoofConstructedFrobeniusWork.initialization_acceptance_iff ctx.csharp p (childContext ctx raw).initial ctx.cubic
    (childContext ctx raw).initialValid a root).mpr
  right
  intro stored found
  exact root_law_inherited ctx raw divides stored (rootLaw stored found)

noncomputable def cost (ctx : Context p height width) (raw : Input p height width) (a : Int) (root : Option (List Int)) : Nat :=
  SchoofModulusConstructionWork.cost ctx.csharp p raw.values.dropLast (inputLead raw) (input_lead_nonzero raw)+
    (prepared ctx raw a root).cost+8

noncomputable def budget (ctx : Context p height width) (raw : Input p height width) : Nat :=
  SchoofModulusConstructionWork.budget ctx.csharp height width+initialBudget (childContext ctx raw)+8

theorem complete_cost (ctx : Context p height width) (raw : Input p height width) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    cost ctx raw a root+SchoofCubicCacheWork.potential height (childContext ctx raw).initial.length width (prepared ctx raw a root).state≤
      budget ctx raw := by
  have normalization := SchoofModulusConstructionWork.cost_bound ctx.csharp p height width ctx.within
    raw.values.dropLast (inputLead raw) (input_lead_nonzero raw)
    (by rw [input_encoding]; exact raw.bounded)
  have initialization := initialization_work (childContext ctx raw) wide a aBound root rootBound
  change (prepared ctx raw a root).cost+SchoofCubicCacheWork.potential height (childContext ctx raw).initial.length width
    (prepared ctx raw a root).state≤ initialBudget (childContext ctx raw) at initialization
  unfold cost budget
  omega

noncomputable def left (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) : Input p height width where
  values := factor ctx input
  canonical := SchoofComputedFactor.canonical ctx input
  long := factor_long ctx input nonunit
  bounded := canonical_bounded p height width ctx.within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (SchoofComputedFactor.canonical ctx input))
    (by have := factor_short ctx input proper; have := ctx.degreeBound; omega)

noncomputable def right (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) : Input p height width where
  values := quotient ctx input
  canonical := quotient_canonical ctx input
  long := (checks ctx input nonunit proper).2.2.2.1
  bounded := canonical_bounded p height width ctx.within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (quotient_canonical ctx input))
    ((quotient_short ctx input nonunit proper).trans ctx.degreeBound)

theorem both_divide (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    denote p (left ctx input nonunit proper).values∣denote p (ctx.initial++[1]) ∧
      denote p (right ctx input nonunit proper).values∣denote p (ctx.initial++[1]) := by
  have product := congrArg (denote p) (checks ctx input nonunit proper).2.2.1
  rw [show denote p (multiplyIntegerLoops p (factor ctx input) (quotient ctx input))=
    denote p (factor ctx input)*denote p (quotient ctx input) from multiplyIntegerLoops_correct p _ _] at product
  exact ⟨⟨denote p (quotient ctx input),product.symm⟩,
    ⟨denote p (factor ctx input),by rw [_root_.mul_comm]; exact product.symm⟩⟩

theorem child_degrees (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    let l := childContext ctx (left ctx input nonunit proper)
    let r := childContext ctx (right ctx input nonunit proper)
    0<l.initial.length ∧ 0<r.initial.length ∧ l.initial.length<ctx.initial.length ∧
      r.initial.length<ctx.initial.length ∧ l.initial.length+r.initial.length=ctx.initial.length := by
  dsimp only
  rw [child_degree,child_degree]
  change 0<(factor ctx input).length-1 ∧ 0<(quotient ctx input).length-1 ∧
    (factor ctx input).length-1<ctx.initial.length ∧ (quotient ctx input).length-1<ctx.initial.length ∧
    (factor ctx input).length-1+((quotient ctx input).length-1)=ctx.initial.length
  have := factor_long ctx input nonunit
  have := (checks ctx input nonunit proper).2.2.2.1
  have := degree_conserved ctx input nonunit proper
  omega

theorem both_construction_work (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    let l := left ctx input nonunit proper
    let r := right ctx input nonunit proper
    cost ctx l a root+cost ctx r a root+
      SchoofCubicCacheWork.potential height (childContext ctx l).initial.length width (prepared ctx l a root).state+
      SchoofCubicCacheWork.potential height (childContext ctx r).initial.length width (prepared ctx r a root).state≤
      budget ctx l+budget ctx r := by
  have l := complete_cost ctx (left ctx input nonunit proper) wide a aBound root rootBound
  have r := complete_cost ctx (right ctx input nonunit proper) wide a aBound root rootBound
  dsimp only
  omega

end Cryptopals.SchoofFactorChildConstruction
