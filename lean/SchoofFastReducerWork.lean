import SchoofFastCellWork

set_option autoImplicit false

/-! Complete state-dependent fast-reduction arithmetic work, including
both native preparation and output policies. Modulus construction is
charged once by the later lifecycle gate, not once per reduction. -/
namespace Cryptopals.SchoofFastReducerWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofNewtonCanonicalStep SchoofNewtonStepWork SchoofPolynomialArithmeticWork
open SchoofSchoolbookWork SchoofFastCellWork

theorem reverse_canonical (p : Nat) (values : List Int) (valid : Canonical p values) :
    Canonical p values.reverse := fun value member => valid value (List.mem_reverse.mp member)

theorem modulus_canonical (p : Nat) (oneLt : 1<p) (initial : List Int) (valid : Canonical p initial) :
    Canonical p (initial++[1]) := by
  intro value member
  rcases List.mem_append.mp member with old | last
  · exact valid value old
  · have same := List.mem_singleton.mp last
    subst value
    exact ⟨by decide,by exact_mod_cast oneLt⟩

theorem high_canonical (p : Nat) (values : List Int) (width : Nat) (valid : Canonical p values) :
    Canonical p (values.rtake width).reverse := by
  simpa only [List.rtake_eq_reverse_take_reverse,List.reverse_reverse] using
    take_canonical p values.reverse width (reverse_canonical p values valid)

theorem raw_product_covers_input (degree : Nat) (values quotient : List Int) (long : degree<values.length)
    (length : quotient.length=values.length-degree) (initial : List Int) (degreeEq : initial.length=degree) :
    (SchoofKaratsubaSource.run quotient (initial++[1])).length=values.length := by
  have nonempty : 0<quotient.length := by omega
  rw [SchoofKaratsubaSource.run_length,SchoofKaratsubaShape.span_positive _ _ nonempty (by simp)]
  simp only [List.length_append,List.length_singleton]
  omega

def preparationCost (csharp : Bool) (p : Nat) (input : List Int) : Nat :=
  normalizationCost p input+
    (if csharp then (SchoofTrimWork.run (reduceIntegerCoefficients p input)).checks else 0)+input.length+2

def preparationBudget (bits inputBits count : Nat) : Nat := count*((inputBits+bits+1)^2+4)+4

theorem preparation_cost_bound (csharp : Bool) (p bits inputBits : Nat) (within : p<2^bits)
    (input : List Int) (bounded : ∀ value ∈ input, value.natAbs.size ≤ inputBits) :
    preparationCost csharp p input ≤ preparationBudget bits inputBits input.length := by
  have norm := SchoofDivisionWrapperWork.normalization_pointwise p bits inputBits within input bounded
  have trim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p input)
  have length : (reduceIntegerCoefficients p input).length=input.length := by simp only [reduceIntegerCoefficients,List.length_map]
  rw [length] at trim
  have selected : (if csharp then (SchoofTrimWork.run (reduceIntegerCoefficients p input)).checks else 0) ≤ input.length+1 := by
    cases csharp
    · exact Nat.zero_le _
    · exact trim
  unfold preparationCost preparationBudget
  simp only [Nat.mul_add] at norm ⊢
  omega

def shortCost (csharp : Bool) (p : Nat) (values : List Int) : Nat :=
  (if csharp then 0 else normalizationCost p values+
    (SchoofTrimWork.run (reduceIntegerCoefficients p values)).checks)+values.length+3

def shortBudget (bits limit : Nat) : Nat := limit*((2*bits+1)^2+4)+5

theorem short_cost_bound (csharp : Bool) (p bits limit : Nat) (within : p<2^bits)
    (values : List Int) (valid : Canonical p values) (length : values.length ≤ limit) :
    shortCost csharp p values ≤ shortBudget bits limit := by
  have norm := SchoofDivisionWrapperWork.normalization_pointwise p bits bits within values
    (fun value member => Nat.size_le.mpr ((cell_nat_abs p value (valid value member)).trans within))
  have trim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p values)
  have mapped : (reduceIntegerCoefficients p values).length=values.length := by simp only [reduceIntegerCoefficients,List.length_map]
  rw [mapped] at trim
  have scaled := Nat.mul_le_mul_right ((2*bits+1)^2+4) length
  have same : bits+bits+1=2*bits+1 := by omega
  rw [same] at norm
  cases csharp <;> simp only [shortCost,Bool.false_eq_true,↓reduceIte]
  · unfold shortBudget
    simp only [Nat.mul_add] at norm scaled ⊢
    omega
  · unfold shortBudget
    have nonnegative : 0 ≤ limit*(2*bits+1)^2 := Nat.zero_le _
    simp only [Nat.mul_add] at *
    omega

def longCost (csharp : Bool) (p : Nat) (initial values cache : List Int) (positive : 0<cache.length) : Nat :=
  let width := values.length-initial.length
  let a := (initial++[1]).reverse
  let grown := SchoofNewtonCacheExecution.grow csharp p a width cache positive
  let inverse := grown.cache.take width
  let high := (values.rtake width).reverse
  let rawQuotient := SchoofKaratsubaSource.run high inverse
  let q := SchoofNewtonFastExecution.quotient csharp p initial.length values inverse
  let multiplied := product csharp p q (initial++[1])
  SchoofNewtonCacheLifecycle.requestCost a width grown+
    productCost csharp p high inverse+retainCost csharp p width rawQuotient+
    productCost csharp p q (initial++[1])+
    sweepCost true true p initial.length width values multiplied+
    sweepCost (!csharp) false p 0 initial.length values multiplied+
    finishCost csharp p initial.length values multiplied+
    3*values.length+initial.length+2*width+8

def longBudget (bits limit : Nat) : Nat :=
  let B := convolutionBits bits limit
  limit.size*(stepBudget bits limit+3)+2*multiplicationBudget bits limit+
    limit*(retainUnit bits B+cellBudget bits B+finishBudget bits (B+1)+9)+18

theorem long_cost_bound (csharp : Bool) (p bits limit : Nat) (oneLt : 1<p) (within : p<2^bits)
    (initial values cache : List Int) (positive : 0<cache.length) (long : initial.length<values.length)
    (initialValid : Canonical p initial) (valuesValid : Canonical p values) (cacheValid : Canonical p cache)
    (modulusBound : initial.length+1 ≤ limit) (valuesBound : values.length ≤ limit) (cacheBound : cache.length ≤ limit) :
    longCost csharp p initial values cache positive ≤ longBudget bits limit := by
  have fieldPositive : 0<p := by omega
  let width := values.length-initial.length
  let a := (initial++[1]).reverse
  let grown := SchoofNewtonCacheExecution.grow csharp p a width cache positive
  let inverse := grown.cache.take width
  let high := (values.rtake width).reverse
  let rawQuotient := SchoofKaratsubaSource.run high inverse
  let q := SchoofNewtonFastExecution.quotient csharp p initial.length values inverse
  let multiplied := product csharp p q (initial++[1])
  have widthBound : width ≤ limit := (Nat.sub_le _ _).trans valuesBound
  have widthPositive : 0<width := by dsimp only [width]; omega
  have modulusValid := modulus_canonical p oneLt initial initialValid
  have aValid : Canonical p a := reverse_canonical p _ modulusValid
  have inverseValid : Canonical p inverse := take_canonical p _ width
    (SchoofNewtonCacheExecution.cache_canonical csharp p fieldPositive a width cache positive cacheValid)
  have inverseLength : inverse.length=width := SchoofNewtonCacheExecution.returned_length csharp p a width cache positive
  have inverseBound : inverse.length ≤ limit := by rw [inverseLength]; exact widthBound
  have highLength : high.length=width := SchoofNewtonFastExecution.high_slice_length values width (Nat.sub_le _ _)
  have highBound : high.length ≤ limit := by rw [highLength]; exact widthBound
  have highValid : Canonical p high := high_canonical p values width valuesValid
  have qLength : q.length=width := SchoofNewtonFastExecution.quotient_length csharp p initial.length values inverse long (by rw [inverseLength]; exact widthPositive)
  have qBound : q.length ≤ limit := by rw [qLength]; exact widthBound
  have qValid : Canonical p q := SchoofNewtonFastExecution.quotient_canonical csharp p initial.length fieldPositive values inverse
  have modulusLength : (initial++[1]).length ≤ limit := by simpa only [List.length_append,List.length_singleton] using modulusBound
  have growWork := SchoofNewtonCacheExecution.logarithmic_cost csharp p bits limit fieldPositive within a width cache positive aValid cacheValid widthBound cacheBound
  have logarithm := Nat.mul_le_mul_right (stepBudget bits limit+3) (Nat.size_le_size widthBound)
  have aLength : a.length ≤ limit := by simpa only [a,List.length_reverse] using modulusLength
  have requestWork : SchoofNewtonCacheLifecycle.requestCost a width grown ≤ limit.size*(stepBudget bits limit+3)+2*limit+4 := by
    unfold SchoofNewtonCacheLifecycle.requestCost
    dsimp only [grown] at *
    omega
  have firstWork := product_cost_bound csharp p bits limit within high inverse highBound inverseBound highValid inverseValid
  have quotientWork := retain_cost_bound csharp p bits width (convolutionBits bits limit) within rawQuotient
    (raw_coefficient_bits p bits limit within high inverse highBound inverseBound highValid inverseValid)
  have quotientScale := Nat.mul_le_mul_right (retainUnit bits (convolutionBits bits limit)+1) widthBound
  have secondWork := product_cost_bound csharp p bits limit within q (initial++[1]) qBound modulusLength qValid modulusValid
  have valuesBits : ∀ index, (cell values index).natAbs.size ≤ convolutionBits bits limit :=
    fun index => (canonical_cell_bits p bits fieldPositive within values valuesValid index).trans (convolution_bits_ge bits limit)
  have productBits : ∀ index, (cell multiplied index).natAbs.size ≤ convolutionBits bits limit :=
    product_cell_bits csharp p bits limit fieldPositive within q (initial++[1]) qBound modulusLength qValid modulusValid
  have highWork := sweep_cost_bound true true p bits (convolutionBits bits limit) initial.length width fieldPositive within values multiplied valuesBits productBits
  have lowWork := sweep_cost_bound (!csharp) false p bits (convolutionBits bits limit) 0 initial.length fieldPositive within values multiplied valuesBits productBits
  have rowScale : width*cellBudget bits (convolutionBits bits limit)+initial.length*cellBudget bits (convolutionBits bits limit) ≤ 
      limit*cellBudget bits (convolutionBits bits limit) := by
    rw [← Nat.add_mul]
    exact Nat.mul_le_mul_right _ (by dsimp only [width]; omega)
  have finishWork := finish_cost_bound csharp p bits (convolutionBits bits limit+1) initial.length fieldPositive within
    (by have := convolution_bits_ge bits limit; omega) values multiplied
    (fun index _ => subtraction_bits _ _ _ (valuesBits index) (productBits index))
  have finishScale := Nat.mul_le_mul_right (finishBudget bits (convolutionBits bits limit+1)) (show initial.length ≤ limit by omega)
  change SchoofNewtonCacheLifecycle.requestCost a width grown+
    productCost csharp p high inverse+retainCost csharp p width rawQuotient+
    productCost csharp p q (initial++[1])+
    sweepCost true true p initial.length width values multiplied+
    sweepCost (!csharp) false p 0 initial.length values multiplied+
    finishCost csharp p initial.length values multiplied+
    3*values.length+initial.length+2*width+8 ≤ _
  unfold longBudget
  dsimp only
  simp only [Nat.mul_add] at requestWork quotientWork quotientScale ⊢
  omega

def cost (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) : Nat :=
  let values := SchoofReductionWrapperWork.prepare p csharp input
  preparationCost csharp p input+
    if values.length ≤ initial.length then shortCost csharp p values
    else longCost csharp p initial values cache positive

def budget (bits inputBits count limit : Nat) : Nat :=
  preparationBudget bits inputBits count+max (shortBudget bits limit) (longBudget bits limit)

theorem cost_bound (csharp : Bool) (p bits inputBits limit : Nat) (oneLt : 1<p) (within : p<2^bits)
    (initial input cache : List Int) (positive : 0<cache.length)
    (initialValid : Canonical p initial) (cacheValid : Canonical p cache)
    (modulusBound : initial.length+1 ≤ limit) (inputBound : input.length ≤ limit) (cacheBound : cache.length ≤ limit)
    (bounded : ∀ value ∈ input, value.natAbs.size ≤ inputBits) :
    cost csharp p initial input cache positive ≤ budget bits inputBits input.length limit := by
  have preparation := preparation_cost_bound csharp p bits inputBits within input bounded
  let values := SchoofReductionWrapperWork.prepare p csharp input
  have valid : Canonical p values := SchoofReductionWrapperWork.prepare_canonical p (by omega) csharp input
  have length : values.length ≤ limit := (SchoofReductionWrapperWork.prepare_length p csharp input).trans inputBound
  unfold cost
  dsimp only
  split
  · change preparationCost csharp p input+shortCost csharp p values ≤ _
    have short := short_cost_bound csharp p bits limit within values valid length
    have maximum := le_max_left (shortBudget bits limit) (longBudget bits limit)
    unfold budget
    omega
  · rename_i long
    change preparationCost csharp p input+longCost csharp p initial values cache positive ≤ _
    have actual := long_cost_bound csharp p bits limit oneLt within initial values cache positive (by exact Nat.lt_of_not_ge long)
      initialValid valid cacheValid modulusBound length cacheBound
    have maximum := le_max_right (shortBudget bits limit) (longBudget bits limit)
    unfold budget
    omega

end Cryptopals.SchoofFastReducerWork
