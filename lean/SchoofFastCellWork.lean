import SchoofNewtonFastExecution

set_option autoImplicit false

/-! Raw fast-remainder subtraction, literal native finish policies and
complete per-cell arithmetic charges. Raw Python products are not
assumed to be field cells. -/
namespace Cryptopals.SchoofFastCellWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSchoolbookWork SchoofNewtonStepWork SchoofPolynomialArithmeticWork

theorem subtraction_bits (left right : Int) (bits : Nat)
    (hl : left.natAbs.size ≤ bits) (hr : right.natAbs.size ≤ bits) :
    (left-right).natAbs.size ≤ bits+1 := by
  have absolute := Int.natAbs_sub_le left right
  have l := Nat.size_le.mp hl
  have r := Nat.size_le.mp hr
  apply Nat.size_le.mpr
  rw [pow_succ]
  omega

theorem canonical_cell_bits (p bits : Nat) (positive : 0<p) (within : p<2^bits)
    (values : List Int) (valid : Canonical p values) (index : Nat) :
    (cell values index).natAbs.size ≤ bits :=
  Nat.size_le.mpr ((cell_nat_abs p _ (cell_canonical p positive values index valid)).trans within)

theorem convolution_bits_ge (bits limit : Nat) : bits ≤ convolutionBits bits limit := by
  unfold convolutionBits
  omega

theorem difference_cell_bits (csharp : Bool) (p bits limit : Nat) (positive : 0<p) (within : p<2^bits)
    (values left right : List Int) (valuesValid : Canonical p values)
    (leftValid : Canonical p left) (rightValid : Canonical p right)
    (leftBound : left.length≤limit) (rightBound : right.length≤limit) (index : Nat) :
    (cell values index-cell (SchoofNewtonCanonicalStep.product csharp p left right) index).natAbs.size ≤
      convolutionBits bits limit+1 := by
  exact subtraction_bits _ _ _
    ((canonical_cell_bits p bits positive within values valuesValid index).trans (convolution_bits_ge bits limit))
    (product_cell_bits csharp p bits limit positive within left right leftBound rightBound leftValid rightValid index)

def differences (count : Nat) (values multiplied : List Int) : List Int :=
  (List.range count).map (fun index => cell values index-cell multiplied index)

theorem differences_length (count : Nat) (values multiplied : List Int) :
    (differences count values multiplied).length=count := by
  simp only [differences,List.length_map,List.length_range]

theorem differences_bits (count bits : Nat) (values multiplied : List Int)
    (bounded : ∀ index<count, (cell values index-cell multiplied index).natAbs.size≤bits) :
    ∀ value ∈ differences count values multiplied, value.natAbs.size≤bits := by
  intro value member
  obtain ⟨index,occurs,same⟩ := List.mem_map.mp member
  rw [← same]
  exact bounded index (List.mem_range.mp occurs)

theorem reduced_differences (p count : Nat) (values multiplied : List Int) :
    reduceIntegerCoefficients p (differences count values multiplied)=
      cells p count (fun index => cell values index-cell multiplied index) := by
  simp only [reduceIntegerCoefficients,differences,cells,List.map_map,Function.comp_def]

def finishInput (csharp : Bool) (p count : Nat) (values multiplied : List Int) : List Int :=
  if csharp then differences count values multiplied
  else reduceIntegerCoefficients p (differences count values multiplied)

theorem native_output_eq (csharp : Bool) (p count : Nat) (values multiplied : List Int) :
    normalizeFieldArray p (finishInput csharp p count values multiplied)=
      SchoofNewtonFastExecution.output p count values multiplied := by
  have twice : reduceIntegerCoefficients p (reduceIntegerCoefficients p (differences count values multiplied))=
      reduceIntegerCoefficients p (differences count values multiplied) := by
    simp only [reduceIntegerCoefficients,List.map_map,Function.comp_def,Int.emod_emod]
  cases csharp
  · simp only [finishInput,Bool.false_eq_true,↓reduceIte,reduced_differences,SchoofNewtonFastExecution.output]
  · change normalizeFieldArray p (differences count values multiplied)=
      normalizeFieldArray p (cells p count (fun index => cell values index-cell multiplied index))
    rw [← reduced_differences]
    unfold normalizeFieldArray
    rw [twice]

def cellCost (normalize compared : Bool) (p : Nat) (values multiplied : List Int) (index : Nat) : Nat :=
  let left := cell values index
  let right := cell multiplied index
  charge left right+(if normalize then charge (left-right) p else 0)+
    (if compared then charge ((left-right)%(p:Int)) 0 else 0)+6

def cellBudget (bits coefficientBits : Nat) : Nat :=
  (2*coefficientBits+1)^2+(coefficientBits+bits+2)^2+(bits+1)^2+6

theorem cell_cost_bound (normalize compared : Bool) (p bits coefficientBits : Nat)
    (positive : 0<p) (within : p<2^bits) (values multiplied : List Int) (index : Nat)
    (hl : (cell values index).natAbs.size≤coefficientBits)
    (hr : (cell multiplied index).natAbs.size≤coefficientBits) :
    cellCost normalize compared p values multiplied index≤cellBudget bits coefficientBits := by
  have subtract := SchoofSubtractionRowWork.charge_of_sizes _ _ _ _ hl hr
  have modulo := SchoofSubtractionRowWork.charge_of_sizes
    (cell values index-cell multiplied index) p (coefficientBits+1) bits
    (subtraction_bits _ _ _ hl hr) (Nat.size_le.mpr within)
  have residue : ((cell values index-cell multiplied index)%(p:Int)).natAbs.size≤bits :=
    Nat.size_le.mpr ((cell_nat_abs p _ (modulo_cell p positive _)).trans within)
  have compare := SchoofSubtractionRowWork.charge_of_sizes _ 0 bits 0 residue (by decide)
  have optionalModulo : (if normalize then charge (cell values index-cell multiplied index) p else 0)≤
      (coefficientBits+bits+2)^2 := by
    cases normalize
    · exact Nat.zero_le _
    · change charge (cell values index-cell multiplied index) p≤_
      simpa only [show coefficientBits+1+bits+1=coefficientBits+bits+2 by omega] using modulo
  have optionalCompare : (if compared then charge ((cell values index-cell multiplied index)%(p:Int)) 0 else 0)≤
      (bits+1)^2 := by cases compared <;> simp only [Bool.false_eq_true,↓reduceIte] <;> omega
  unfold cellCost cellBudget
  dsimp only
  have equal : coefficientBits+coefficientBits+1=2*coefficientBits+1 := by omega
  rw [equal] at subtract
  omega

def sweepCost (normalize compared : Bool) (p start count : Nat) (values multiplied : List Int) : Nat :=
  ((List.range count).map (fun offset => cellCost normalize compared p values multiplied (start+offset))).sum+1

theorem sweep_cost_bound (normalize compared : Bool) (p bits coefficientBits start count : Nat)
    (positive : 0<p) (within : p<2^bits) (values multiplied : List Int)
    (hl : ∀ index, (cell values index).natAbs.size≤coefficientBits)
    (hr : ∀ index, (cell multiplied index).natAbs.size≤coefficientBits) :
    sweepCost normalize compared p start count values multiplied≤count*cellBudget bits coefficientBits+1 := by
  have all := SchoofSubtractionRowWork.sum_map_bound (List.range count)
    (fun offset => cellCost normalize compared p values multiplied (start+offset)) (cellBudget bits coefficientBits)
    (by intro offset _; exact cell_cost_bound normalize compared p bits coefficientBits positive within values multiplied _ (hl _) (hr _))
  simpa only [sweepCost,List.length_range] using Nat.add_le_add_right all 1

theorem finish_input_length (csharp : Bool) (p count : Nat) (values multiplied : List Int) :
    (finishInput csharp p count values multiplied).length=count := by
  cases csharp <;> simp only [finishInput,Bool.false_eq_true,↓reduceIte,reduceIntegerCoefficients,List.length_map,differences_length]

theorem finish_input_bits (csharp : Bool) (p bits coefficientBits count : Nat)
    (positive : 0<p) (within : p<2^bits) (bitsBound : bits≤coefficientBits)
    (values multiplied : List Int)
    (bounded : ∀ index<count, (cell values index-cell multiplied index).natAbs.size≤coefficientBits) :
    ∀ value ∈ finishInput csharp p count values multiplied, value.natAbs.size≤coefficientBits := by
  cases csharp
  · intro value member
    exact (Nat.size_le.mpr ((cell_nat_abs p value (mapped_canonical p positive _ value member)).trans within)).trans bitsBound
  · exact differences_bits count coefficientBits values multiplied bounded

def finishCost (csharp : Bool) (p count : Nat) (values multiplied : List Int) : Nat :=
  let raw := finishInput csharp p count values multiplied
  normalizationCost p raw+(SchoofTrimWork.run (reduceIntegerCoefficients p raw)).checks

def finishBudget (bits coefficientBits : Nat) : Nat := (coefficientBits+bits+1)^2+3

theorem finish_cost_bound (csharp : Bool) (p bits coefficientBits count : Nat)
    (positive : 0<p) (within : p<2^bits) (bitsBound : bits≤coefficientBits)
    (values multiplied : List Int)
    (bounded : ∀ index<count, (cell values index-cell multiplied index).natAbs.size≤coefficientBits) :
    finishCost csharp p count values multiplied≤count*finishBudget bits coefficientBits+2 := by
  let raw := finishInput csharp p count values multiplied
  have length : raw.length=count := finish_input_length csharp p count values multiplied
  have normalization := SchoofDivisionWrapperWork.normalization_pointwise p bits coefficientBits within raw
    (finish_input_bits csharp p bits coefficientBits count positive within bitsBound values multiplied bounded)
  have trim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p raw)
  have mappedLength : (reduceIntegerCoefficients p raw).length=raw.length := by simp only [reduceIntegerCoefficients,List.length_map]
  rw [mappedLength,length] at trim
  rw [length] at normalization
  unfold finishCost finishBudget
  change normalizationCost p raw+(SchoofTrimWork.run (reduceIntegerCoefficients p raw)).checks≤_
  simp only [Nat.mul_add] at normalization ⊢
  omega

end Cryptopals.SchoofFastCellWork
