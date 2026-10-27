import SchoofSignedSplitRefinement

set_option autoImplicit false

/-! The proper-factor branch computes its gcd, scalar inverse and quotient.
The source's two division checks, literal product check and child guards
are consequences, rather than preconditions, of that computation. -/
namespace Cryptopals.SchoofComputedFactor

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofPointRuntime SchoofSplitGcdPrefix

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def factor (ctx : Context p height width) (input : List Int) : List Int :=
  sourceMonicGcd p input (ctx.initial++[1])

theorem canonical (ctx : Context p height width) (input : List Int) :
    normalizeFieldArray p (factor ctx input)=factor ctx input := sourceMonicGcd_canonical p _ _

theorem nonempty (ctx : Context p height width) (input : List Int) : factor ctx input≠[] := by
  have nonzero := sourceMonicGcd_nonzero_of_parent_nonzero p input (ctx.initial++[1])
    (SchoofNormQuotientModel.modulus_monic ctx).ne_zero
  intro empty
  rw [show sourceMonicGcd p input (ctx.initial++[1])=factor ctx input from rfl,empty] at nonzero
  exact nonzero rfl

noncomputable def lower (ctx : Context p height width) (input : List Int) : List Int := (factor ctx input).dropLast

noncomputable def lead (ctx : Context p height width) (input : List Int) : Int :=
  (factor ctx input).getLast (nonempty ctx input)

theorem encoding (ctx : Context p height width) (input : List Int) :
    lower ctx input++[lead ctx input]=factor ctx input := List.dropLast_append_getLast (nonempty ctx input)

theorem leading_nonzero (ctx : Context p height width) (input : List Int) : (lead ctx input : ZMod p)≠0 := by
  have nonzero := normalizeFieldArray_lead_nonzero p (factor ctx input)
    (by rw [canonical]; exact nonempty ctx input)
  simpa only [canonical,lead] using nonzero

noncomputable def inverse (ctx : Context p height width) (input : List Int) : Int :=
  SchoofReferenceProductWork.inverse p (lead ctx input) (leading_nonzero ctx input)

theorem inverse_computed (ctx : Context p height width) (input : List Int) :
    manualInverseInt p (lead ctx input)=some (inverse ctx input) := SchoofReferenceProductWork.inverse_computed p _ _

theorem inverse_law (ctx : Context p height width) (input : List Int) :
    (lead ctx input : ZMod p)*(inverse ctx input : Int)=1 := SchoofReferenceProductWork.inverse_law p _ _

noncomputable def division (ctx : Context p height width) (input values : List Int) : List Int×List Int :=
  SchoofReferenceProductWork.divide p (lower ctx input) values (lead ctx input) (leading_nonzero ctx input)

theorem division_source (ctx : Context p height width) (input values : List Int) :
    division ctx input values=sourceDivisionResult p (lower ctx input) values (lead ctx input) (inverse ctx input) (inverse_law ctx input) :=
  SchoofReferenceProductWork.division_source p _ _ _ _

noncomputable def quotient (ctx : Context p height width) (input : List Int) : List Int :=
  (division ctx input (ctx.initial++[1])).1

theorem quotient_canonical (ctx : Context p height width) (input : List Int) :
    normalizeFieldArray p (quotient ctx input)=quotient ctx input := by
  unfold quotient
  rw [division_source]
  exact sourceDivisionResult_quotient_canonical p _ _ _ _ _

theorem factor_long (ctx : Context p height width) (input : List Int) (nonunit : factor ctx input≠[1]) :
    1<(factor ctx input).length :=
  sourceMonicGcd_nonunit_long p input (ctx.initial++[1]) (SchoofNormQuotientModel.modulus_monic ctx).ne_zero nonunit

theorem factor_short (ctx : Context p height width) (input : List Int) (proper : factor ctx input≠ctx.initial++[1]) :
    (factor ctx input).length<ctx.initial.length+1 := by
  simpa only [factor,List.length_append,List.length_singleton] using
    sourceMonicGcd_proper_length p input (ctx.initial++[1]) (parentCanonical ctx) (SchoofNormQuotientModel.modulus_monic ctx) proper

theorem checks (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    (division ctx input (ctx.initial++[1])).2=[] ∧ (division ctx input input).2=[] ∧
      multiplyIntegerLoops p (factor ctx input) (quotient ctx input)=ctx.initial++[1] ∧
      1<(quotient ctx input).length ∧
      ∃ notEmpty : quotient ctx input≠[], ((quotient ctx input).getLast notEmpty : ZMod p)≠0 := by
  obtain ⟨other,found,law,parentEmpty,inputEmpty,product,long,top⟩ :=
    sourceMonicGcd_proper_factor_certificate p input (ctx.initial++[1]) (parentCanonical ctx)
      (factor_long ctx input nonunit) (by simpa only [factor,List.length_append,List.length_singleton] using factor_short ctx input proper)
  have same : other=inverse ctx input := Option.some.inj (found.symm.trans (inverse_computed ctx input))
  subst other
  simpa only [quotient,division_source,factor,lower,lead] using ⟨parentEmpty,inputEmpty,product,long,top⟩

theorem quotient_nonempty (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) : quotient ctx input≠[] :=
  (checks ctx input nonunit proper).2.2.2.2.choose

theorem quotient_leading_nonzero (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    ((quotient ctx input).getLast (quotient_nonempty ctx input nonunit proper) : ZMod p)≠0 :=
  (checks ctx input nonunit proper).2.2.2.2.choose_spec

theorem degree_conserved (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    (factor ctx input).length+(quotient ctx input).length=ctx.initial.length+2 := by
  have factorDegree := normalizeFieldArray_natDegree p (factor ctx input) (by rw [canonical]; exact nonempty ctx input)
  rw [canonical] at factorDegree
  have quotientDegree := normalizeFieldArray_natDegree p (quotient ctx input)
    (by rw [quotient_canonical]; exact quotient_nonempty ctx input nonunit proper)
  rw [quotient_canonical] at quotientDegree
  change (denote p (factor ctx input)).natDegree=(factor ctx input).length-1 at factorDegree
  change (denote p (quotient ctx input)).natDegree=(quotient ctx input).length-1 at quotientDegree
  have factorZero : denote p (factor ctx input)≠0 := by
    intro zero
    have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mpr zero
    rw [canonical] at empty
    exact nonempty ctx input empty
  have quotientZero : denote p (quotient ctx input)≠0 := by
    intro zero
    have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mpr zero
    rw [quotient_canonical] at empty
    exact quotient_nonempty ctx input nonunit proper empty
  have product : denote p (factor ctx input)*denote p (quotient ctx input)=denote p (ctx.initial++[1]) := by
    have product := congrArg (denote p) (checks ctx input nonunit proper).2.2.1
    rw [show denote p (multiplyIntegerLoops p (factor ctx input) (quotient ctx input))=
      denote p (factor ctx input)*denote p (quotient ctx input) from multiplyIntegerLoops_correct p _ _] at product
    exact product
  have degree := Polynomial.natDegree_mul factorZero quotientZero
  rw [product,SchoofSignedSplitRefinement.parent_degree ctx] at degree
  have f := List.length_pos_of_ne_nil (nonempty ctx input)
  have q := List.length_pos_of_ne_nil (quotient_nonempty ctx input nonunit proper)
  omega

theorem quotient_short (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    (quotient ctx input).length≤ctx.initial.length := by
  have := degree_conserved ctx input nonunit proper
  have := factor_long ctx input nonunit
  omega

theorem leading_mod_nonzero (ctx : Context p height width) (input : List Int) :
    lead ctx input%(p:Int)≠0 := by
  intro zero
  apply leading_nonzero ctx input
  rw [← cast_mod p (lead ctx input),zero]
  exact Int.cast_zero

end Cryptopals.SchoofComputedFactor
