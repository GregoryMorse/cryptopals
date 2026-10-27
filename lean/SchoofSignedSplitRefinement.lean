import SchoofSplitGcdPrefix
import SchoofSignedTraceOperands

set_option autoImplicit false

/-! Reached split decisions: the actual reduced norm supplies the algebraic
selection model. A signed trace cannot enter the nilpotent error branch,
because its y coefficient vanishes and the parent modulus is squarefree.
No successful split, inverse, or factor is supplied as a premise. -/
namespace Cryptopals.SchoofSignedSplitRefinement

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofPointRuntime SchoofReducedTraceOperands
open SchoofUnitCacheLookupWork SchoofSplitGcdPrefix

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem parent_degree (ctx : Context p height width) :
    (denote p (ctx.initial++[1])).natDegree=ctx.initial.length := by
  simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one]
    using (normalized_modulus_isMonicOfDegree p ctx.initial 1 1 (by simp)).natDegree_eq

theorem constant_square_zero (ctx : Context p height width) (value : Value)
    (constant : SchoofSignedTraceOperands.Constant value)
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) :
    denote p value.1^2%ₘdenote p (ctx.initial++[1])=0 := by
  have meaning := SchoofNormQuotientModel.norm_polynomial ctx value
  rw [empty] at meaning
  have nil : denote p value.2=0 := by rw [constant]; rfl
  simpa only [nil,zero_pow (by decide : (2 : Nat)≠0),zero_mul,sub_zero,
    show denote p ([] : List Int)=0 from rfl] using meaning.symm

theorem signed_norm_nonempty (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value)
    (constant : SchoofSignedTraceOperands.Constant value) (nonzero : value≠([],[]))
    (squarefree : Squarefree (denote p (ctx.initial++[1]))) :
    SchoofPairNormWork.manual p ctx.initial ctx.cubic value≠[] := by
  intro empty
  have degree := SchoofIntegerCertificate.reduced_integer_array_degree p value.1 ctx.initial.length reduced.1.2
  have zero := SchoofComponentSplit.reduced_square_zero_implies_zero
    (denote p (ctx.initial++[1])) (denote p value.1) (SchoofNormQuotientModel.modulus_monic ctx)
    squarefree (by rwa [parent_degree ctx]) (constant_square_zero ctx value constant empty)
  have nil := (normalizeFieldArray_eq_nil_iff_polynomial_zero p value.1).mpr zero
  rw [reduced.1.1] at nil
  exact nonzero (Prod.ext nil constant)

theorem failed_details (ctx : Context p height width) (value : Value)
    (failed : uncached ctx value=none) :
    value≠([],[]) ∧ sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1])≠[1] := by
  constructor
  · intro zero
    simp only [uncached,zero,↓reduceIte] at failed
    cases failed
  · intro unit
    unfold uncached at failed
    rw [unit] at failed
    split at failed <;> simp_all only [↓reduceIte,reduceCtorEq]

theorem signed_failed_proper (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value)
    (constant : SchoofSignedTraceOperands.Constant value)
    (squarefree : Squarefree (denote p (ctx.initial++[1])))
    (state : Runtime) (valid : Valid ctx state) (failed : uncached ctx value=none) :
    (execute ctx value state).kind=.proper := by
  have notUnit := failed_not_unit ctx value state valid failed
  have notWhole : (execute ctx value state).kind≠.whole := by
    intro whole
    have nil := whole_norm_empty ctx value state whole
    rw [(fields ctx value state).1] at nil
    change (SchoofPairNormWork.step ctx.csharp p ctx.initial ctx.cubic value state.arithmetic).value=[] at nil
    rw [SchoofPairNormWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value state.arithmetic valid.2.1] at nil
    exact signed_norm_nonempty ctx value reduced constant (failed_details ctx value failed).1 squarefree nil
  cases kind : (execute ctx value state).kind with
  | proper => rfl
  | unitRejected => exact False.elim (notUnit kind)
  | whole => exact False.elim (notWhole kind)

theorem failed_reference_cache (ctx : Context p height width) (value : Value)
    (cache : SchoofIntegerZeroCache.Cache p ctx.initial
      (fun coordinate => (SchoofNormQuotientModel.model ctx).norm coordinate.constant coordinate.timesY))
    (failed : uncached ctx value=none) :
    SchoofIntegerZeroCache.cachedZeroTest p ctx.initial _ cache ⟨value.1,value.2⟩=none := by
  rw [SchoofIntegerZeroCache.cachedZeroTest_eq_uncached]
  change (if value.1=[] ∧ value.2=[] then some true else
    if sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1])=[1]
    then some false else none)=none
  have nonzero := (failed_details ctx value failed).1
  have notEmpty : ¬(value.1=[] ∧ value.2=[]) := by
    intro empty; exact nonzero (Prod.ext empty.1 empty.2)
  simp only [ite_eq_right notEmpty,ite_eq_right (failed_details ctx value failed).2]

theorem selection_of_actual_failure (ctx : Context p height width)
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (value : Value) (root : Option (Polynomial (ZMod p)))
    (parentValid : SchoofComponentInvariant.Valid original (denote p ctx.cubic) ⟨denote p (ctx.initial++[1]),root⟩)
    (originalSquarefree : Squarefree original) (reduced : ReducedValue p ctx.initial.length value)
    (projected : ∀ raw, root=some raw → SchoofSignedTraceOperands.Constant value)
    (failed : uncached ctx value=none) (twoNonzero : (2 : K)≠0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : denote p ctx.cubic*inverseF=denote p (ctx.initial++[1])*quotientF+1) :
    Nonempty (SchoofSourceSplitSelection.Selection p ctx.initial value.1 value.2 ctx.cubic
      (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) root) := by
  let cache := SchoofIntegerZeroCache.empty p ctx.initial
    (fun coordinate => (SchoofNormQuotientModel.model ctx).norm coordinate.constant coordinate.timesY)
  exact SchoofSourceSplitSelection.selection_of_failed_test p hom original ctx.initial value.1 value.2 ctx.cubic
    (SchoofNormQuotientModel.model ctx) root parentValid originalSquarefree (parentCanonical ctx)
    reduced.1.1 reduced.2.1 reduced.1.2 reduced.2.2 projected cache
    (failed_reference_cache ctx value cache failed) twoNonzero inverseF quotientF cubicCertificate

end Cryptopals.SchoofSignedSplitRefinement
