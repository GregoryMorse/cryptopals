import SchoofComputedSignInverse
import SchoofSelectedRootAlgebra

set_option autoImplicit false

/-! Literal selected/opposite integer arrays, using the actual computed
inverse. The curve and distinctness guards are derived in the quotient
ring; canonical and degree bounds come from the manual arithmetic. -/
namespace Cryptopals.SchoofSelectedRootArrays

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofPointRuntime SchoofReducedTraceOperands

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def root (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : List Int :=
  SchoofModularProductWork.manual p ctx.initial (sourceIntegerNeg p value.1) (SchoofComputedSignInverse.inverse ctx value reduced unit)

noncomputable def opposite (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : List Int := sourceIntegerNeg p (root ctx value reduced unit)

theorem root_reduced (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : ReducedArray p ctx.initial.length (root ctx value reduced unit) :=
  product_reduced ctx.initial _ _

theorem opposite_reduced (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) : ReducedArray p ctx.initial.length (opposite ctx value reduced unit) :=
  negative_reduced _ _ (root_reduced ctx value reduced unit)

theorem roots_bounded (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) :
    Bounded height width (root ctx value reduced unit) ∧ Bounded height width (opposite ctx value reduced unit) := by
  constructor
  · exact canonical_bounded p height width ctx.within _
      (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (root_reduced ctx value reduced unit).1)
      ((root_reduced ctx value reduced unit).2.trans ctx.degreeBound)
  · exact canonical_bounded p height width ctx.within _
      (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (opposite_reduced ctx value reduced unit).1)
      ((opposite_reduced ctx value reduced unit).2.trans ctx.degreeBound)

theorem root_meaning (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) :
    denote p (root ctx value reduced unit)=SchoofSelectedRootAlgebra.selected (denote p (ctx.initial++[1]))
      (denote p value.1) (denote p (SchoofComputedSignInverse.inverse ctx value reduced unit)) := by
  unfold root
  rw [SchoofNormQuotientModel.product_polynomial,SchoofNormQuotientModel.negative_polynomial]
  rfl

theorem opposite_meaning (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) :
    denote p (opposite ctx value reduced unit)= -denote p (root ctx value reduced unit) :=
  SchoofNormQuotientModel.negative_polynomial _

theorem norm_zero (ctx : Context p height width) (value : Value)
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) :
    (denote p value.1^2-denote p value.2^2*denote p ctx.cubic)%ₘdenote p (ctx.initial++[1])=0 := by
  have meaning := SchoofNormQuotientModel.norm_polynomial ctx value
  rw [empty] at meaning
  exact meaning.symm

theorem root_curve (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1])
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) :
    SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic (root ctx value reduced unit) := by
  obtain ⟨quotient,certificate⟩ := SchoofComputedSignInverse.inverse_certificate ctx value reduced unit
  unfold SchoofConstructedFrobeniusWork.RootLaw
  rw [root_meaning]
  exact SchoofSelectedRootAlgebra.selected_curve _ _ _ _ _ quotient (SchoofNormQuotientModel.modulus_monic ctx)
    (norm_zero ctx value empty) certificate

theorem opposite_curve (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1])
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) :
    SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic (opposite ctx value reduced unit) := by
  unfold SchoofConstructedFrobeniusWork.RootLaw
  rw [opposite_meaning,neg_sq]
  exact root_curve ctx value reduced unit empty

theorem roots_distinct (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1])
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[])
    (two : (2 : ZMod p)≠0) (coprime : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    root ctx value reduced unit≠opposite ctx value reduced unit := by
  obtain ⟨quotient,certificate⟩ := SchoofComputedSignInverse.inverse_certificate ctx value reduced unit
  obtain ⟨left,right,bezout⟩ := coprime
  have cubic : denote p ctx.cubic*right=denote p (ctx.initial++[1])*(-left)+1 := by linear_combination bezout
  have positive : 0<(denote p (ctx.initial++[1])).natDegree := by
    rw [SchoofSignedSplitRefinement.parent_degree]
    exact ctx.positive
  have different := SchoofSelectedRootAlgebra.selected_distinct _ _ _ _ _ quotient right (-left)
    (SchoofNormQuotientModel.modulus_monic ctx) positive two (norm_zero ctx value empty) certificate cubic
  intro equal
  have mapped := congrArg (fun cells => AdjoinRoot.mk (denote p (ctx.initial++[1])) (denote p cells)) equal
  rw [opposite_meaning,root_meaning,map_neg] at mapped
  exact different mapped

end Cryptopals.SchoofSelectedRootArrays
