import SEAElkiesFixedNegationWork
import SEAEtaNormalizeWork

set_option autoImplicit false
set_option Elab.async false

/-! Source padded coefficient addition followed by full field reduction,
trailing-zero trimming and output copying. Raw sums and index controls
are priced before reduction; the C# signed-remainder branch is retained.
The incoming count and canonical cells derive every local operand bound. -/
namespace Cryptopals.SEAElkiesFixedAddWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofCrtStepWork SchoofFixedCanonicalArrays SEAFieldScalarWork

structure Report where
  value : List Int
  work : Nat

def raw (left right : List Int) : List Int :=
  List.ofFn (fun i : Fin (max left.length right.length) => left.getD i.val 0+right.getD i.val 0)

def reduced (csharp : Bool) (p : Nat) (left right : List Int) : List Int :=
  (raw left right).map (normalize csharp p)

def controls (count index : Nat) : Nat := charge index count+charge index 1+charge count 0+12
def indexUnit (width : Nat) : Nat := (2*(width.size+2)+1)^2
def controlBudget (width : Nat) : Nat := 3*indexUnit width+12

def cellWork (csharp : Bool) (p : Nat) (left right : List Int) (index : Nat) : Nat :=
  charge (left.getD index 0) (right.getD index 0)+
    normalizeCost csharp p (left.getD index 0+right.getD index 0)+controls (max left.length right.length) index

def headerWork (left right : List Int) : Nat :=
  charge left.length right.length+charge (max left.length right.length : Nat) 0+
    charge (max left.length right.length : Nat) 1+12

def compute (csharp : Bool) (p : Nat) (left right : List Int) : Report :=
  let trimmed := SEAEtaTrimWork.compute (reduced csharp p left right)
  ⟨trimmed.values,(∑ i∈Finset.range (max left.length right.length),cellWork csharp p left right i)+
    trimmed.work+headerWork left right⟩

def cellBudget (p width : Nat) : Nat := (2*p.size+1)^2+normalizeBudget p (p.size+1)+controlBudget width
def headerBudget (width : Nat) : Nat := 3*indexUnit width+12
def budget (p width : Nat) : Nat := width*cellBudget p width+SEAEtaTrimWork.budget width p.size+headerBudget width

theorem raw_length (left right : List Int) : (raw left right).length=max left.length right.length := List.length_ofFn

theorem reduced_length (csharp : Bool) (p : Nat) (left right : List Int) :
    (reduced csharp p left right).length=max left.length right.length := by
  rw [reduced,List.length_map,raw_length]

theorem reduced_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    reduced csharp p left right=reduceIntegerCoefficients p (raw left right) := by
  unfold reduced reduceIntegerCoefficients
  exact List.map_congr_left (fun value _ => normalize_exact csharp p (Fact.out : Nat.Prime p).pos value)

theorem value_normalization (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    (compute csharp p left right).value=normalizeFieldArray p (raw left right) := by
  change (SEAEtaTrimWork.compute (reduced csharp p left right)).values=_
  rw [SEAEtaTrimWork.values_exact,SEAEtaTrim.trim_exact,reduced_exact]
  rfl

theorem reduced_bits (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    SEASeriesReductionWork.Bounded (reduced csharp p left right) p.size := by
  intro value member
  obtain ⟨original,_,rfl⟩ := List.mem_map.mp member
  exact normalize_bits csharp p (Fact.out : Nat.Prime p).pos original

theorem getD_canonical (p : Nat) (positive : 0 < p) (values : List Int) (valid : Canonical p values) (index : Nat) :
    Cell p (values.getD index 0) := by
  by_cases inside : index < values.length
  · rw [List.getD_eq_getElem _ _ inside]
    exact valid _ (List.getElem_mem inside)
  · rw [List.getD_eq_default _ _ (by omega)]
    exact ⟨by omega,by exact_mod_cast positive⟩

theorem controls_cost (width count index : Nat) (countBound : count ≤ width) (inside : index ≤ count) :
    controls count index ≤ controlBudget width := by
  have countBits : (count : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size countBound).trans (by omega : width.size ≤ width.size+2)
  have indexBits : (index : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size (inside.trans countBound)).trans (by omega : width.size ≤ width.size+2)
  have zero : (0 : Int).natAbs.size ≤ width.size+2 := by simp
  have one : (1 : Int).natAbs.size ≤ width.size+2 := by change 1 ≤ width.size+2; omega
  have a := charge_bound index count (width.size+2) indexBits countBits
  have b := charge_bound index 1 (width.size+2) indexBits one
  have c := charge_bound count 0 (width.size+2) countBits zero
  unfold controls controlBudget indexUnit
  omega

theorem header_cost (width : Nat) (left right : List Int) (leftBound : left.length ≤ width) (rightBound : right.length ≤ width) :
    headerWork left right ≤ headerBudget width := by
  have leftBits : (left.length : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size leftBound).trans (by omega : width.size ≤ width.size+2)
  have rightBits : (right.length : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size rightBound).trans (by omega : width.size ≤ width.size+2)
  have countBits : ((max left.length right.length : Nat) : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size (max_le leftBound rightBound)).trans (by omega : width.size ≤ width.size+2)
  have a := charge_bound left.length right.length (width.size+2) leftBits rightBits
  have b := charge_bound (max left.length right.length : Nat) 0 (width.size+2) countBits (by simp)
  have c := charge_bound (max left.length right.length : Nat) 1 (width.size+2) countBits (by change 1 ≤ width.size+2; omega)
  unfold headerWork headerBudget indexUnit
  omega

theorem cell_cost (csharp : Bool) (p width : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftValid : Canonical p left) (rightValid : Canonical p right)
    (leftBound : left.length ≤ width) (rightBound : right.length ≤ width) (index : Nat)
    (inside : index < max left.length right.length) : cellWork csharp p left right index ≤ cellBudget p width := by
  have l := getD_canonical p (Fact.out : Nat.Prime p).pos left leftValid index
  have r := getD_canonical p (Fact.out : Nat.Prime p).pos right rightValid index
  have addition := charge_bound (left.getD index 0) (right.getD index 0) p.size
    (canonical_bits _ p p.size l (Nat.le_refl _)) (canonical_bits _ p p.size r (Nat.le_refl _))
  have sumBits := SchoofPolynomialArithmeticWork.sum_bits p p.size (Nat.lt_size_self p) _ _ l r
  have reduction := normalize_complete_cost csharp p (p.size+1) (Fact.out : Nat.Prime p).pos _ sumBits
  have loopControl := controls_cost width (max left.length right.length) index (max_le leftBound rightBound) inside.le
  unfold cellWork cellBudget
  omega

theorem complete_cost (csharp : Bool) (p width : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftValid : Canonical p left) (rightValid : Canonical p right)
    (leftBound : left.length ≤ width) (rightBound : right.length ≤ width) :
    (compute csharp p left right).work ≤ budget p width := by
  have cells := Finset.sum_le_sum (s := Finset.range (max left.length right.length))
    (fun i member => cell_cost csharp p width left right leftValid rightValid leftBound rightBound i (Finset.mem_range.mp member))
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at cells
  have countBound := max_le leftBound rightBound
  have scaled := Nat.mul_le_mul_right (cellBudget p width) countBound
  have trimmed := SEAEtaTrimWork.complete_cost (reduced csharp p left right) p.size (reduced_bits csharp p left right)
  rw [reduced_length] at trimmed
  have largerTrim := SEAEtaNormalizeWork.row_budget_mono (max left.length right.length) width p.size countBound
  have header := header_cost width left right leftBound rightBound
  unfold compute budget
  dsimp only
  omega

theorem raw_polynomial (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    denote p (raw left right)=denote p left+denote p right := by
  unfold denote
  ext index
  rw [SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD,
    Polynomial.coeff_add,SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD,
    SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD]
  by_cases inside : index < max left.length right.length
  · rw [List.getD_eq_getElem _ _ (by rw [raw_length]; exact inside)]
    simp only [raw,List.getElem_ofFn,Int.cast_add]
  · rw [List.getD_eq_default (raw left right) 0 (by rw [raw_length]; omega),
      List.getD_eq_default left 0 (by omega),List.getD_eq_default right 0 (by omega)]
    simp only [Int.cast_zero,add_zero]

theorem output_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    normalizeFieldArray p (compute csharp p left right).value=(compute csharp p left right).value := by
  rw [value_normalization]
  exact normalizeFieldArray_idempotent p _

theorem output_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    Canonical p (compute csharp p left right).value :=
  SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (output_normalized csharp p left right)

theorem output_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    (compute csharp p left right).value.length ≤ max left.length right.length := by
  rw [value_normalization]
  exact (normalizeFieldArray_length_le p _).trans_eq (raw_length left right)

theorem polynomial_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    denote p (compute csharp p left right).value=denote p left+denote p right := by
  rw [value_normalization]
  change fromCoefficients (castCoefficients p (normalizeFieldArray p (raw left right)))=_
  rw [normalizeFieldArray_polynomial]
  exact raw_polynomial p left right

theorem value_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    (compute csharp p left right).value=sourceIntegerAdd p left right := by
  have field := polynomial_value csharp p left right
  have equality := normalizeFieldArray_eq_of_polynomial_eq p (compute csharp p left right).value (sourceIntegerAdd p left right)
    (field.trans (sourceIntegerAdd_correct p left right).symm)
  rwa [output_normalized,SchoofPolynomialArrayBounds.source_add_canonical] at equality

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    (compute false p left right).value=(compute true p left right).value := by rw [value_exact,value_exact]

end Cryptopals.SEAElkiesFixedAddWork
