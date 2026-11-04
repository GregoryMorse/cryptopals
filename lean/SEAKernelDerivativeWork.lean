import SchoofDerivativeWork
import SEAKernelNormalizeWork
import SEAEtaTrimWork

set_option autoImplicit false
set_option Elab.async false

/-! Indexed derivative preparation on the original kernel coefficients.
The public caller supplies length at least two; the mathematical list
model is also total for the empty and constant convenience cases.
Both signed-remainder policies, all raw products, and the final trim/copy
are charged from original coefficient heights and original array length. -/
namespace Cryptopals.SEAKernelDerivativeWork

open SchoofCrtStepWork

def rowWork (limit start : Nat) : List Int → Nat
  | [] => charge start limit+2
  | value::rest => charge start limit+charge start 1+charge start value+8+rowWork limit (start+1) rest

def controlBits (coefficientBits length : Nat) : Nat := coefficientBits+(length+1).size+3

def rowBudget (coefficientBits length count : Nat) : Nat :=
  (count+1)*(3*(2*controlBits coefficientBits length+1)^2+10)

def rawBits (coefficientBits length : Nat) : Nat := (length-1).size+coefficientBits

structure Report where
  values : List Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (kernel : List Int) : Report :=
  let raw := SchoofDerivativeWork.raw 1 kernel.tail
  let reduced := SEAKernelNormalizeWork.reduce csharp p raw
  let trimmed := SEAEtaTrimWork.compute reduced.values
  ⟨trimmed.values,rowWork kernel.length 1 kernel.tail+reduced.work+trimmed.work+charge kernel.length 1+8⟩

def budget (p coefficientBits length : Nat) : Nat :=
  rowBudget coefficientBits length (length-1)+
    SEAKernelNormalizeWork.budget p (rawBits coefficientBits length) (length-1)+
    SEAEtaTrimWork.budget (length-1) p.size+(2*controlBits coefficientBits length+1)^2+8

attribute [local irreducible] SEAKernelNormalizeWork.reduce SEAKernelNormalizeWork.budget
attribute [local irreducible] SEAEtaTrimWork.compute SEAEtaTrimWork.budget

theorem control_index (coefficientBits length index : Nat) (inside : index ≤ length+1) :
    (index : Int).natAbs.size ≤ controlBits coefficientBits length := by
  simp only [Int.natAbs_natCast]
  exact (Nat.size_le_size inside).trans (by unfold controlBits; omega)

theorem complete_row_cost (coefficientBits limit start : Nat) (values : List Int)
    (fits : start+values.length ≤ limit+1) (bounded : SEASeriesReductionWork.Bounded values coefficientBits) :
    rowWork limit start values ≤ rowBudget coefficientBits limit values.length := by
  let bits := controlBits coefficientBits limit
  induction values generalizing start with
  | nil =>
      have test := charge_bound start limit bits
        (control_index coefficientBits limit start (by simpa only [List.length_nil,Nat.add_zero] using fits))
        (control_index coefficientBits limit limit (by omega))
      change charge start limit+2 ≤ 1*(3*(2*bits+1)^2+10)
      omega
  | cons value rest ih =>
      have index := control_index coefficientBits limit start (by simp only [List.length_cons] at fits; omega)
      have test := charge_bound start limit bits index (control_index coefficientBits limit limit (by omega))
      have one := charge_bound start 1 bits index (by change 1 ≤ bits; unfold bits controlBits; omega)
      have product := charge_bound start value bits index ((bounded value List.mem_cons_self).trans (by unfold bits controlBits; omega))
      have later := ih (start+1) (by simp only [List.length_cons] at fits; omega)
        (fun v h => bounded v (List.mem_cons_of_mem value h))
      simp only [rowWork,rowBudget,List.length_cons,Nat.add_mul,Nat.one_mul] at *
      dsimp only [bits] at test one product
      omega

theorem raw_bounded (coefficientBits : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    SEASeriesReductionWork.Bounded (SchoofDerivativeWork.raw 1 kernel.tail) (rawBits coefficientBits kernel.length) := by
  apply SchoofDerivativeWork.raw_bits
  · rw [List.length_tail]
    omega
  · exact fun value member => bounded value (List.mem_of_mem_tail member)

theorem reduced_length (csharp : Bool) (p : Nat) (kernel : List Int) :
    (SEAKernelNormalizeWork.reduce csharp p (SchoofDerivativeWork.raw 1 kernel.tail)).values.length=kernel.length-1 := by
  rw [SEAKernelNormalizeWork.result_length,SchoofDerivativeWork.raw_length,List.length_tail]

theorem result_exact (csharp : Bool) (p : Nat) (positive : 0<p) (kernel : List Int) :
    (compute csharp p kernel).values=SchoofIntegerCertificate.integerDerivative p kernel := by
  change (SEAEtaTrimWork.compute (SEAKernelNormalizeWork.reduce csharp p (SchoofDerivativeWork.raw 1 kernel.tail)).values).values=_
  rw [SEAEtaTrimWork.values_exact,SEAEtaTrim.trim_exact,SEAKernelNormalizeWork.values_erasure]
  have normalization : SEAFieldScalarWork.normalize csharp p=(fun value : Int => value%(p : Int)) :=
    funext (SEAFieldScalarWork.normalize_exact csharp p positive)
  rw [normalization]
  exact SchoofDerivativeWork.result_exact p kernel

theorem result_field (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (kernel : List Int) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p (compute csharp p kernel).values)=
      (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel)).derivative := by
  rw [result_exact csharp p (Fact.out : Nat.Prime p).pos]
  exact SchoofIntegerCertificate.integerDerivative_correct p kernel

theorem result_width (csharp : Bool) (p : Nat) (kernel : List Int) :
    (compute csharp p kernel).values.length ≤ kernel.length-1 := by
  exact (SEAEtaTrimWork.width_bound _).trans (by rw [reduced_length])

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (kernel : List Int) :
    SchoofIntBridge.normalizeFieldArray p (compute csharp p kernel).values=(compute csharp p kernel).values := by
  rw [result_exact csharp p positive,← SchoofDerivativeWork.result_exact p kernel]
  exact SchoofDerivativeWork.result_canonical p kernel

theorem result_bits (csharp : Bool) (p : Nat) (positive : 0<p) (kernel : List Int) :
    SEASeriesReductionWork.Bounded (compute csharp p kernel).values p.size := by
  exact SEAEtaTrimWork.bounds_preserved _ p.size
    (SEAKernelNormalizeWork.canonical_bits p _ (SEAKernelNormalizeWork.result_canonical csharp p positive _))

theorem complete_cost (csharp : Bool) (p coefficientBits : Nat) (positive : 0<p)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    (compute csharp p kernel).work ≤ budget p coefficientBits kernel.length := by
  have rows := complete_row_cost coefficientBits kernel.length 1 kernel.tail
    (by rw [List.length_tail]; omega) (fun value member => bounded value (List.mem_of_mem_tail member))
  rw [List.length_tail] at rows
  have reduce := SEAKernelNormalizeWork.complete_cost csharp p (rawBits coefficientBits kernel.length) positive
    (SchoofDerivativeWork.raw 1 kernel.tail) (raw_bounded coefficientBits kernel bounded)
  rw [SchoofDerivativeWork.raw_length,List.length_tail] at reduce
  have trim := SEAEtaTrimWork.complete_cost
    (SEAKernelNormalizeWork.reduce csharp p (SchoofDerivativeWork.raw 1 kernel.tail)).values p.size
    (SEAKernelNormalizeWork.canonical_bits p _ (SEAKernelNormalizeWork.result_canonical csharp p positive _))
  rw [reduced_length] at trim
  have address := charge_bound kernel.length 1 (controlBits coefficientBits kernel.length)
    (by simp only [Int.natAbs_natCast]; exact (Nat.size_le_size (by omega : kernel.length ≤ kernel.length+1)).trans (by unfold controlBits; omega))
    (by change 1 ≤ controlBits coefficientBits kernel.length; unfold controlBits; omega)
  change rowWork kernel.length 1 kernel.tail+
    (SEAKernelNormalizeWork.reduce csharp p (SchoofDerivativeWork.raw 1 kernel.tail)).work+
    (SEAEtaTrimWork.compute (SEAKernelNormalizeWork.reduce csharp p (SchoofDerivativeWork.raw 1 kernel.tail)).values).work+
    charge kernel.length 1+8 ≤ _
  unfold budget
  omega

theorem host_agreement (p : Nat) (positive : 0<p) (kernel : List Int) :
    (compute false p kernel).values=(compute true p kernel).values := by
  rw [result_exact false p positive,result_exact true p positive]

end Cryptopals.SEAKernelDerivativeWork
