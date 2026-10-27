import SchoofDerivativeCheck
import SchoofNormInverseWork

set_option autoImplicit false

/-! The actual derivative preparation used before the odd-torsion trace:
multiply every coefficient by its source index, normalize the generated
array, and trim it. Both hosts use this same low-first array program. -/
namespace Cryptopals.SchoofDerivativeWork

open SchoofIntBridge SchoofIntegerCertificate SchoofCanonicalCoefficients
open SchoofSignedProductWork SchoofSchoolbookWork

def raw (start : Nat) : List Int → List Int
  | [] => []
  | value::rest => (start:Int)*value::raw (start+1) rest

def multiplyCost (start : Nat) : List Int → Nat
  | [] => 1
  | value::rest => charge (start:Int) value+3+multiplyCost (start+1) rest

def result (p : Nat) (values : List Int) : List Int :=
  normalizeFieldArray p (raw 1 values.tail)

def cost (p : Nat) (values : List Int) : Nat :=
  multiplyCost 1 values.tail+normalizationCost p (raw 1 values.tail)+
    (SchoofTrimWork.run (reduceIntegerCoefficients p (raw 1 values.tail))).checks+values.length+4

def budget (height indexBits count : Nat) : Nat :=
  count*((indexBits+height+1)^2+(indexBits+2*height+1)^2+7)+10

theorem raw_length (start : Nat) (values : List Int) : (raw start values).length=values.length := by
  induction values generalizing start with
  | nil => rfl
  | cons value rest ih => simp only [raw,List.length_cons,ih]

theorem reduce_raw (p start : Nat) (values : List Int) :
    reduceIntegerCoefficients p (raw start values)=integerWeightedDerivative p start values := by
  induction values generalizing start with
  | nil => rfl
  | cons value rest ih =>
      change (start:Int)*value%(p:Int)::reduceIntegerCoefficients p (raw (start+1) rest)=
        (start:Int)*value%(p:Int)::integerWeightedDerivative p (start+1) rest
      rw [ih]

theorem result_exact (p : Nat) (values : List Int) : result p values=integerDerivative p values := by
  cases values with
  | nil => rfl
  | cons value rest => exact congrArg trimIntegerHighZeros (reduce_raw p 1 rest)

theorem result_canonical (p : Nat) (values : List Int) :
    normalizeFieldArray p (result p values)=result p values := normalizeFieldArray_idempotent p _

theorem result_length (p : Nat) (values : List Int) : (result p values).length≤values.length-1 := by
  have bound := normalizeFieldArray_length_le p (raw 1 values.tail)
  simpa only [raw_length,List.length_tail,result] using bound

theorem product_bits (index : Nat) (value : Int) (height indexBits : Nat)
    (indexBound : index.size≤ indexBits) (valueBound : value.natAbs.size≤height) :
    ((index:Int)*value).natAbs.size≤ indexBits+height := by
  apply Nat.size_le.mpr
  rw [Int.natAbs_mul,Int.natAbs_natCast,pow_add]
  exact (Nat.mul_le_mul_right value.natAbs (Nat.le_of_lt (Nat.size_le.mp indexBound))).trans_lt
    (Nat.mul_lt_mul_of_pos_left (Nat.size_le.mp valueBound) (by positivity))

theorem raw_bits (start limit height : Nat) (values : List Int)
    (fits : start+values.length≤limit+1)
    (bounded : ∀ value∈values, value.natAbs.size≤height) :
    ∀ value∈raw start values, value.natAbs.size≤limit.size+height := by
  induction values generalizing start with
  | nil => intro value member; cases member
  | cons value rest ih =>
      intro output member
      rcases List.mem_cons.mp member with first|later
      · subst output
        exact product_bits start value height limit.size (Nat.size_le_size (by simp only [List.length_cons] at fits; omega))
          (bounded value List.mem_cons_self)
      · exact ih (start+1) (by simp only [List.length_cons] at fits; omega)
          (fun cell found => bounded cell (List.mem_cons_of_mem value found)) output later

theorem multiply_cost_bound (start limit height : Nat) (values : List Int)
    (fits : start+values.length≤limit+1)
    (bounded : ∀ value∈values, value.natAbs.size≤height) :
    multiplyCost start values≤values.length*((limit.size+height+1)^2+3)+1 := by
  induction values generalizing start with
  | nil => simp only [multiplyCost,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons value rest ih =>
      have cell := SchoofSubtractionRowWork.charge_of_sizes (start:Int) value limit.size height
        (by simpa only [Int.natAbs_natCast] using Nat.size_le_size (show start≤limit by simp only [List.length_cons] at fits; omega))
        (bounded value List.mem_cons_self)
      have later := ih (start+1) (by simp only [List.length_cons] at fits; omega)
        (fun cell found => bounded cell (List.mem_cons_of_mem value found))
      simp only [multiplyCost,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem normalization_cost_bound (p rawBits height : Nat) (within : p<2^height) (values : List Int)
    (bounded : ∀ value∈values, value.natAbs.size≤rawBits) :
    normalizationCost p values≤values.length*((rawBits+height+1)^2+2)+1 := by
  have cells := SchoofSubtractionRowWork.sum_map_bound values
    (fun value => (value.natAbs.size+p.size+1)^2+2) ((rawBits+height+1)^2+2) (by
      intro value member
      exact Nat.add_le_add_right (Nat.pow_le_pow_left (by have := bounded value member; have := Nat.size_le.mpr within; omega) 2) 2)
  exact Nat.add_le_add_right cells 1

theorem cost_bound (p height : Nat) (within : p<2^height) (values : List Int)
    (bounded : ∀ value∈values, value.natAbs.size≤height) :
    cost p values≤budget height (values.length-1).size (values.length-1) := by
  have tailBound : ∀ value∈values.tail, value.natAbs.size≤height :=
    fun value member => bounded value (List.mem_of_mem_tail member)
  have fits : 1+values.tail.length≤(values.length-1)+1 := by rw [List.length_tail]; omega
  have multiplication := multiply_cost_bound 1 (values.length-1) height values.tail fits tailBound
  have normalization := normalization_cost_bound p ((values.length-1).size+height) height within
    (raw 1 values.tail) (raw_bits 1 (values.length-1) height values.tail fits tailBound)
  have trimming := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p (raw 1 values.tail))
  have reducedLength : (reduceIntegerCoefficients p (raw 1 values.tail)).length=values.length-1 := by
    simp only [reduceIntegerCoefficients,List.length_map,raw_length,List.length_tail]
  rw [reducedLength] at trimming
  simp only [raw_length,List.length_tail] at multiplication normalization
  unfold cost budget
  simp only [Nat.mul_add] at *
  have sizes : values.length≤values.length-1+1 := by omega
  have same : (values.length-1).size+height+height+1=(values.length-1).size+2*height+1 := by omega
  rw [same] at normalization
  omega

theorem monic_cost_bound (p height : Nat) (within : p<2^height) (initial : List Int)
    (bounded : ∀ value∈initial++[1], value.natAbs.size≤height) :
    cost p (initial++[1])≤budget height initial.length.size initial.length := by
  simpa only [List.length_append,List.length_singleton,Nat.add_sub_cancel] using cost_bound p height within (initial++[1]) bounded

end Cryptopals.SchoofDerivativeWork
