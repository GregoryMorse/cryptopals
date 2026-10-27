import SchoofReducedTraceOperands
import SchoofSourceSplitSelection

set_option autoImplicit false

/-! The actual source-order reduced norm instantiates the existing split
selection model over every monic quotient, including reducible moduli.
The meaning is a polynomial remainder identity, derived without root
enumeration or an irreducibility premise. -/
namespace Cryptopals.SchoofNormQuotientModel

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofPointRuntime SchoofReducedTraceOperands

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem modulus_monic (ctx : Context p height width) : (denote p (ctx.initial++[1])).Monic := by
  have monic := (normalized_modulus_isMonicOfDegree p ctx.initial 1 1 (by simp)).monic
  simpa only [Polynomial.Monic,denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using monic

theorem remainder_fixed (ctx : Context p height width) (value : Polynomial (ZMod p)) :
    (value%ₘdenote p (ctx.initial++[1]))%ₘdenote p (ctx.initial++[1])=value%ₘdenote p (ctx.initial++[1]) :=
  (modByMonic_eq_self_iff (modulus_monic ctx)).mpr (degree_modByMonic_lt value (modulus_monic ctx))

theorem sum_polynomial (ctx : Context p height width) (left right : List Int) :
    denote p (SchoofModularSumWork.manual p ctx.initial left right)=
      (denote p left+denote p right)%ₘdenote p (ctx.initial++[1]) := by
  have actual := SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial
    (addCoefficientLists left right) ctx.initialValid
  rw [SchoofModularSumWork.raw_polynomial] at actual
  exact actual

theorem product_polynomial (ctx : Context p height width) (left right : List Int) :
    denote p (SchoofModularProductWork.manual p ctx.initial left right)=
      (denote p left*denote p right)%ₘdenote p (ctx.initial++[1]) := by
  have actual := SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial
    (multiplyIntegerLoops p left right) ctx.initialValid
  rw [show denote p (multiplyIntegerLoops p left right)=denote p left*denote p right from
    multiplyIntegerLoops_correct p left right] at actual
  exact actual

theorem negative_polynomial (value : List Int) : denote p (sourceIntegerNeg p value)= -denote p value :=
  sourceIntegerNeg_correct p value

theorem norm_polynomial (ctx : Context p height width) (value : Value) :
    denote p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value)=
      (denote p value.1^2-denote p value.2^2*denote p ctx.cubic)%ₘdenote p (ctx.initial++[1]) := by
  have scaled : denote p (SchoofModularProductWork.manual p ctx.initial
      (SchoofModularProductWork.manual p ctx.initial value.2 value.2)
      (SchoofCubicCacheWork.manual p ctx.initial ctx.cubic))=
      (denote p value.2*denote p value.2*denote p ctx.cubic)%ₘdenote p (ctx.initial++[1]) := by
    rw [product_polynomial,product_polynomial,
      show denote p (SchoofCubicCacheWork.manual p ctx.initial ctx.cubic)=
        denote p ctx.cubic%ₘdenote p (ctx.initial++[1]) from
        SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial ctx.cubic ctx.initialValid,
      ← mul_modByMonic]
  unfold SchoofPairNormWork.manual
  rw [sum_polynomial,negative_polynomial,scaled,product_polynomial,add_modByMonic,neg_modByMonic,
    remainder_fixed,remainder_fixed]
  simpa only [sub_eq_add_neg,pow_two] using (sub_modByMonic (denote p value.1*denote p value.1)
    (denote p value.2*denote p value.2*denote p ctx.cubic) (denote p (ctx.initial++[1]))).symm

theorem norm_reduced (ctx : Context p height width) (value : Value) :
    ReducedArray p ctx.initial.length (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) :=
  sum_reduced ctx.initial _ _

def model (ctx : Context p height width) : SchoofSourceSplitSelection.NormModel p ctx.initial ctx.cubic where
  norm := fun u v => SchoofPairNormWork.manual p ctx.initial ctx.cubic (u,v)
  canonical := fun u v => (norm_reduced ctx (u,v)).1
  short := by
    intro u v
    have length := (norm_reduced ctx (u,v)).2
    simp only [List.length_append,List.length_singleton]
    omega
  meaning := fun u v => norm_polynomial ctx (u,v)

theorem model_arrays_equal (ctx : Context p height width)
    (other : SchoofSourceSplitSelection.NormModel p ctx.initial ctx.cubic) (u v : List Int) :
    (model ctx).norm u v=other.norm u v := by
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ ((model ctx).meaning u v |>.trans (other.meaning u v).symm)
  rw [(model ctx).canonical u v,other.canonical u v] at same
  exact same

theorem norm_eq_python (ctx : Context p height width) (value : Value) :
    SchoofPairNormWork.manual p ctx.initial ctx.cubic value=
      SchoofIntegerCertificate.pythonReducedNorm p ctx.initial 1 1 value.1 value.2 ctx.cubic :=
  model_arrays_equal ctx (SchoofSourceSplitSelection.pythonModel p ctx.initial ctx.cubic) value.1 value.2

theorem norm_eq_csharp (ctx : Context p height width) (value : Value) :
    SchoofPairNormWork.manual p ctx.initial ctx.cubic value=
      SchoofIntegerCertificate.csharpReducedNorm p ctx.initial 1 1 value.1 value.2 ctx.cubic :=
  model_arrays_equal ctx (SchoofSourceSplitSelection.csharpModel p ctx.initial ctx.cubic) value.1 value.2

theorem reached_norm_polynomial (ctx : Context p height width) (value : Value)
    (state : SchoofCubicCacheWork.State) (correct : SchoofCubicCacheWork.Correct p ctx.initial ctx.cubic state) :
    denote p (SchoofPairNormWork.step ctx.csharp p ctx.initial ctx.cubic value state).value=
      (denote p value.1^2-denote p value.2^2*denote p ctx.cubic)%ₘdenote p (ctx.initial++[1]) := by
  rw [SchoofPairNormWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value state correct]
  exact norm_polynomial ctx value

end Cryptopals.SchoofNormQuotientModel
