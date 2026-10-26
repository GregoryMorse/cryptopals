import SchoofNewtonCacheLifecycle
import SchoofReductionWrapperWork
import SchoofNewtonOutput

set_option autoImplicit false

/-! Literal fixed-width fast quotient, raw/normalized product policies,
the derived high-cell guard and final canonical remainder. The reciprocal
is served by the generated cache loop, with no successful-guard premise. -/
namespace Cryptopals.SchoofNewtonFastExecution

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofNewtonCanonicalStep SchoofNewtonListBridge SchoofNewtonInteger SchoofNewtonInverse

def quotient (csharp : Bool) (p degree : Nat) (values inverse : List Int) : List Int :=
  let width := values.length-degree
  (retain csharp p width (SchoofKaratsubaSource.run (values.rtake width).reverse inverse)).reverse

def highGuard (p degree : Nat) (values multiplied : List Int) : Bool :=
  (List.range (values.length-degree)).all (fun offset => decide ((cell values (degree+offset)-cell multiplied (degree+offset))%(p:Int)=0))

def output (p degree : Nat) (values multiplied : List Int) : List Int :=
  normalizeFieldArray p (cells p degree (fun index => cell values index-cell multiplied index))

theorem reverse_denotation_congr (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (sameLength : left.length=right.length) (positive : 0<left.length) (same : denote p left=denote p right) :
    denote p left.reverse=denote p right.reverse := by
  have leftReverse := reverse_eq_reflect (castCoefficients p left) (by rw [castCoefficients_length]; exact positive)
  have rightReverse := reverse_eq_reflect (castCoefficients p right) (by rw [castCoefficients_length]; omega)
  rw [← cast_reverse] at leftReverse rightReverse
  simp only [castCoefficients_length] at leftReverse rightReverse
  change denote p left.reverse=(denote p left).reflect (left.length-1) at leftReverse
  change denote p right.reverse=(denote p right).reflect (right.length-1) at rightReverse
  rw [leftReverse,rightReverse,sameLength,same]

theorem high_slice_length (values : List Int) (width : Nat) (within : width ≤ values.length) :
    (values.rtake width).reverse.length=width := by
  rw [List.length_reverse,List.rtake_eq_reverse_take_reverse]
  simp only [List.length_reverse,List.length_take,Nat.min_eq_left within]

theorem raw_quotient_has_width (_p degree : Nat) (values inverse : List Int) (long : degree<values.length)
    (positive : 0 < inverse.length) :
    values.length-degree ≤ (SchoofKaratsubaSource.run (values.rtake (values.length-degree)).reverse inverse).length := by
  rw [SchoofKaratsubaSource.run_length,high_slice_length values (values.length-degree) (by omega)]
  unfold SchoofKaratsubaShape.span
  simp only [show values.length-degree≠0 by omega,show inverse.length≠0 by omega,false_or,↓reduceIte]
  omega

theorem quotient_length (csharp : Bool) (p degree : Nat) (values inverse : List Int) (long : degree<values.length)
    (positive : 0 < inverse.length) : (quotient csharp p degree values inverse).length=values.length-degree := by
  have available := raw_quotient_has_width p degree values inverse long positive
  cases csharp
  · change (reduceIntegerCoefficients p ((SchoofKaratsubaSource.run (values.rtake (values.length-degree)).reverse inverse).take (values.length-degree))).reverse.length=_
    simp only [List.length_reverse,reduceIntegerCoefficients,List.length_map,List.length_take,Nat.min_eq_left available]
  · change (paddedTake (values.length-degree) _).reverse.length=_
    rw [List.length_reverse,paddedTake_length]

theorem quotient_canonical (csharp : Bool) (p degree : Nat) (positive : 0<p) (values inverse : List Int) :
    Canonical p (quotient csharp p degree values inverse) := by
  have retained : Canonical p (retain csharp p (values.length-degree)
      (SchoofKaratsubaSource.run (values.rtake (values.length-degree)).reverse inverse)) := by
    cases csharp
    · exact mapped_canonical p positive _
    · exact padded_canonical p positive _ _ (normalized_canonical p positive _)
  intro value member
  exact retained value (List.mem_reverse.mp member)

theorem quotient_denotation (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (degree : Nat)
    (values inverse : List Int) (long : degree<values.length) (positive : 0 < inverse.length) :
    denote p (quotient csharp p degree values inverse)=
      denote p (paddedTake (values.length-degree) (SchoofKaratsuba.karatsuba (values.rtake (values.length-degree)).reverse inverse)).reverse := by
  let width := values.length-degree
  let high := (values.rtake width).reverse
  have available := raw_quotient_has_width p degree values inverse long positive
  change width ≤ (SchoofKaratsubaSource.run high inverse).length at available
  have retainedLength : (retain csharp p width (SchoofKaratsubaSource.run high inverse)).length=width := by
    cases csharp
    · simp only [retain,Bool.false_eq_true,↓reduceIte,reduceIntegerCoefficients,List.length_map,List.length_take,Nat.min_eq_left available]
    · exact paddedTake_length width _
  apply reverse_denotation_congr p
  · rw [retainedLength,paddedTake_length]
  · rw [retainedLength]; dsimp only [width]; omega
  · rw [retain_denotation,padded_denotation]
    apply congrArg (truncate width)
    exact (SchoofKaratsubaSource.cast_run_polynomial p high inverse).trans
      (SchoofKaratsuba.cast_karatsuba_correct p high inverse).symm

theorem long_difference_remainder (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial values inverse : List Int)
    (long : initial.length<values.length) (positive : 0 < inverse.length)
    (correct : (X : Polynomial (ZMod p))^(values.length-initial.length) ∣
      1-denote p ((initial ++ [1]).reverse)*denote p inverse) :
    denote p values-denote p (product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1])) =
      denote p values %ₘ denote p (initial ++ [1]) := by
  let modulus := denote p (initial ++ [1])
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degree : modulus.natDegree=initial.length := by
    simpa only [modulus,denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.natDegree_eq
  have monic : modulus.Monic := by
    simpa only [modulus,denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.monic
  have reverse : denote p ((initial ++ [1]).reverse)=modulus.reflect modulus.natDegree := by
    rw [denote,cast_reverse,reverse_eq_reflect _ (by simp [castCoefficients_length]),castCoefficients_length]
    simp only [List.length_append,List.length_singleton,Nat.add_sub_cancel]
    rw [degree]
    rfl
  have actual := integer_fast_reduction_eq_remainder p modulus values inverse (values.length-initial.length)
    (by omega) monic (by omega) (by rw [← reverse]; exact correct)
  change denote p values-modulus*denote p (paddedTake (values.length-initial.length)
    (SchoofKaratsuba.karatsuba (values.rtake (values.length-initial.length)).reverse inverse)).reverse = _ at actual
  rw [← quotient_denotation csharp p initial.length values inverse long positive] at actual
  rw [product_denotation]
  simpa only [modulus,denote,_root_.mul_comm] using actual

theorem high_guard_accepts (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial values inverse : List Int)
    (long : initial.length<values.length) (positive : 0 < inverse.length)
    (correct : (X : Polynomial (ZMod p))^(values.length-initial.length) ∣
      1-denote p ((initial ++ [1]).reverse)*denote p inverse) :
    highGuard p initial.length values (product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1]))=true := by
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degree : (denote p (initial ++ [1])).natDegree=initial.length := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.natDegree_eq
  have monic : (denote p (initial ++ [1])).Monic := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.monic
  have low := degree_modByMonic_lt (denote p values) monic
  rw [Polynomial.degree_eq_natDegree monic.ne_zero,degree] at low
  apply List.all_eq_true.mpr
  intro offset _
  have zero := Polynomial.coeff_eq_zero_of_degree_lt (low.trans_le (show (initial.length:WithBot Nat) ≤ (initial.length+offset:Nat) by exact_mod_cast Nat.le_add_right initial.length offset))
  have equation := congrArg (fun polynomial : Polynomial (ZMod p) => polynomial.coeff (initial.length+offset))
    (long_difference_remainder csharp p initial values inverse long positive correct)
  rw [Polynomial.coeff_sub,coefficient_cell,coefficient_cell,zero] at equation
  have residues := (ZMod.intCast_eq_intCast_iff' (cell values (initial.length+offset)-
    cell (product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1])) (initial.length+offset)) 0 p).mp
      (by simpa only [Int.cast_sub,Int.cast_zero] using equation)
  simpa only [Int.zero_emod,decide_eq_true_eq] using residues

theorem output_denotation (p : Nat) [Fact (Nat.Prime p)] (degree : Nat) (values multiplied : List Int) :
    denote p (output p degree values multiplied)=truncate degree (denote p values-denote p multiplied) := by
  have normalized := normalizeFieldArray_polynomial p (cells p degree (fun index => cell values index-cell multiplied index))
  change denote p (output p degree values multiplied)=denote p (cells p degree _) at normalized
  rw [normalized]
  apply cells_truncate p
  intro index _
  simp only [Polynomial.coeff_sub,coefficient_cell,Int.cast_sub]

theorem output_remainder (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial values inverse : List Int)
    (long : initial.length<values.length) (positive : 0 < inverse.length)
    (correct : (X : Polynomial (ZMod p))^(values.length-initial.length) ∣
      1-denote p ((initial ++ [1]).reverse)*denote p inverse) :
    denote p (output p initial.length values (product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1]))) =
      denote p values %ₘ denote p (initial ++ [1]) := by
  rw [output_denotation,long_difference_remainder csharp p initial values inverse long positive correct]
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degree : (denote p (initial ++ [1])).natDegree=initial.length := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.natDegree_eq
  have monic : (denote p (initial ++ [1])).Monic := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.monic
  unfold truncate
  apply (modByMonic_eq_self_iff (monic_X.pow initial.length)).mpr
  have low := degree_modByMonic_lt (denote p values) monic
  rw [Polynomial.degree_eq_natDegree monic.ne_zero,degree] at low
  simpa only [degree_X_pow] using low

structure Report where
  values : List Int
  cache : List Int
  widths : List Nat

def execute (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) : Report :=
  let values := SchoofReductionWrapperWork.prepare p csharp input
  if values.length ≤ initial.length then ⟨normalizeFieldArray p values,cache,[]⟩
  else
    let width := values.length-initial.length
    let grown := SchoofNewtonCacheExecution.grow csharp p ((initial ++ [1]).reverse) width cache positive
    let inverse := grown.cache.take width
    let multiplied := product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1])
    ⟨output p initial.length values multiplied,grown.cache,grown.widths⟩

theorem execute_canonical (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) :
    normalizeFieldArray p (execute csharp p initial input cache positive).values=(execute csharp p initial input cache positive).values := by
  unfold execute
  dsimp only
  split
  · exact normalizeFieldArray_idempotent p _
  · exact normalizeFieldArray_idempotent p _

theorem execute_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial input cache : List Int)
    (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p ((initial ++ [1]).reverse)*denote p cache) :
    let final := (execute csharp p initial input cache positive).cache
    (X : Polynomial (ZMod p))^final.length ∣ 1-denote p ((initial ++ [1]).reverse)*denote p final := by
  unfold execute
  dsimp only
  split
  · exact correct
  · generalize reversed : ((initial ++ [1]).reverse)=a at correct ⊢
    exact SchoofNewtonCacheExecution.reciprocal csharp p a
      ((SchoofReductionWrapperWork.prepare p csharp input).length-initial.length) cache positive correct

theorem execute_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial input cache : List Int)
    (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p ((initial ++ [1]).reverse)*denote p cache) :
    denote p (execute csharp p initial input cache positive).values=denote p input %ₘ denote p (initial ++ [1]) := by
  let values := SchoofReductionWrapperWork.prepare p csharp input
  have prepared : denote p values=denote p input := SchoofReductionWrapperWork.prepare_polynomial p csharp input
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degree : (denote p (initial ++ [1])).natDegree=initial.length := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.natDegree_eq
  have monic : (denote p (initial ++ [1])).Monic := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.monic
  unfold execute
  dsimp only
  split
  · rename_i short
    change values.length ≤ initial.length at short
    have highCells := SchoofFastReduction.remainder_of_high_cells (denote p (initial ++ [1])) (denote p values) 0 monic (by
      intro index high
      simp only [mul_zero,sub_zero]
      exact fromCoefficients_coeff_outside _ index (by rw [castCoefficients_length]; rw [degree] at high; omega))
    have normalized : denote p (normalizeFieldArray p values)=denote p values := normalizeFieldArray_polynomial p values
    change denote p (normalizeFieldArray p values)=_
    rw [normalized]
    simpa only [mul_zero,sub_zero,prepared] using highCells
  · rename_i long
    change ¬values.length ≤ initial.length at long
    have sourceLong : initial.length<values.length := by omega
    have widthPositive : 0<values.length-initial.length := by omega
    let width := values.length-initial.length
    let grown := SchoofNewtonCacheExecution.grow csharp p ((initial ++ [1]).reverse) width cache positive
    let inverse := grown.cache.take width
    have cacheLength : grown.cache.length=max cache.length width := SchoofNewtonCacheExecution.length_exact csharp p ((initial ++ [1]).reverse) width cache positive
    have inverseLength : inverse.length=width := by simp only [inverse,List.length_take,cacheLength]; omega
    have grownCorrect : (X : Polynomial (ZMod p))^grown.cache.length ∣
        1-denote p ((initial ++ [1]).reverse)*denote p grown.cache := by
      dsimp only [grown]
      generalize reversed : ((initial ++ [1]).reverse)=a at correct ⊢
      exact SchoofNewtonCacheExecution.reciprocal csharp p a width cache positive correct
    have inverseCorrect : (X : Polynomial (ZMod p))^width ∣
        1-denote p ((initial ++ [1]).reverse)*denote p inverse := by
      dsimp only [inverse]
      generalize cached : grown.cache=full at cacheLength grownCorrect ⊢
      generalize reversed : ((initial ++ [1]).reverse)=a at grownCorrect ⊢
      rw [take_denotation]
      exact reciprocal_truncate (denote p a) (denote p full) full.length width (by omega) grownCorrect
    have actual := output_remainder csharp p initial values inverse sourceLong (by rw [inverseLength]; exact widthPositive) inverseCorrect
    change denote p (output p initial.length values (product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1]))) = _
    rw [actual,prepared]

theorem long_guard_from_cache (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial values cache : List Int)
    (positive : 0<cache.length) (long : initial.length<values.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p ((initial ++ [1]).reverse)*denote p cache) :
    let inverse := SchoofNewtonCacheExecution.returned csharp p ((initial ++ [1]).reverse) (values.length-initial.length) cache positive
    highGuard p initial.length values (product csharp p (quotient csharp p initial.length values inverse) (initial ++ [1]))=true := by
  apply high_guard_accepts csharp p initial values _ long
  · rw [SchoofNewtonCacheExecution.returned_length]; omega
  · exact SchoofNewtonCacheExecution.returned_reciprocal csharp p _ _ cache positive correct

end Cryptopals.SchoofNewtonFastExecution
