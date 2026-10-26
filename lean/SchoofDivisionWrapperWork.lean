import SchoofDivisionLoopWork
import EuclidInverseWork

set_option autoImplicit false

/-! Complete arithmetic work of ordinary polynomial division: input
normalization, the manual scalar inverse, quotient allocation, actual
division rows and pops, and final quotient normalization. No particular
input, trace, or successful inverse is supplied as a work certificate. -/
namespace Cryptopals.SchoofDivisionWrapperWork

open SchoofIntBridge SchoofCanonicalCoefficients

theorem normalization_pointwise (p bits inputBits : Nat) (within : p<2^bits) (values : List Int)
    (bounded : ∀ value ∈ values, value.natAbs.size ≤ inputBits) :
    SchoofSchoolbookWork.normalizationCost p values ≤ values.length*((inputBits+bits+1)^2+2)+1 := by
  have modulusBits := Nat.size_le.mpr within
  have sumBound := SchoofSubtractionRowWork.sum_map_bound values
    (fun value => (value.natAbs.size+p.size+1)^2+2) ((inputBits+bits+1)^2+2) (by
      intro value member
      have square := Nat.pow_le_pow_left (show value.natAbs.size+p.size+1 ≤ inputBits+bits+1 by
        have size := bounded value member; omega) 2
      omega)
  exact Nat.add_le_add_right sumBound 1

theorem normalization_canonical (p bits : Nat) (within : p<2^bits) (values : List Int)
    (valid : Canonical p values) :
    SchoofSchoolbookWork.normalizationCost p values ≤ values.length*((2*bits+1)^2+2)+1 := by
  have bound := normalization_pointwise p bits bits within values (fun value member =>
    Nat.size_le.mpr ((cell_nat_abs p value (valid value member)).trans within))
  simpa only [two_mul] using bound

theorem manual_inverse_canonical (p : Nat) (positive : 0<p) (value inverse : Int)
    (found : manualInverseInt p value = some inverse) : Cell p inverse := by
  unfold manualInverseInt manualInverseNat at found
  dsimp only at found
  split at found
  · have equal := Option.some.inj found
    rw [← equal]
    exact modulo_cell p positive _
  · cases found

noncomputable def execute (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) : SchoofDivisionLoopWork.Report :=
  let values := normalizeFieldArray p input
  let quotient := List.replicate (values.length-initial.length) (0:Int)
  SchoofDivisionLoopWork.run p initial lead inverseLead inverseLaw values quotient
    (by simp [quotient]) (by intro index within _; simp [quotient])

noncomputable def result (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) : List Int × List Int :=
  let report := execute p initial input lead inverseLead inverseLaw
  (normalizeFieldArray p report.quotient,report.values)

noncomputable def cost (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) : Nat :=
  let values := normalizeFieldArray p input
  let report := execute p initial input lead inverseLead inverseLaw
  SchoofSchoolbookWork.normalizationCost p input +
    (SchoofTrimWork.run (reduceIntegerCoefficients p input)).checks +
    (values.length-initial.length) + report.cost +
    SchoofSchoolbookWork.normalizationCost p report.quotient +
    (SchoofTrimWork.run (reduceIntegerCoefficients p report.quotient)).checks +
    EuclidInverseWork.wrapperCost lead.toNat p + 4

def budget (bits inputBits count degree : Nat) : Nat :=
  (count-degree)*SchoofDivisionLoopWork.perRowBudget bits degree +
    count*((inputBits+bits+1)^2+2+(2*bits+1)^2+2+4)+EuclidInverseWork.inverseBudget bits+9

theorem result_exact (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) :
    result p initial input lead inverseLead inverseLaw = sourceDivisionResult p initial input lead inverseLead inverseLaw := by
  have equal := SchoofDivisionLoopWork.result_exact p initial lead inverseLead inverseLaw
    (normalizeFieldArray p input) (List.replicate ((normalizeFieldArray p input).length-initial.length) (0:Int))
    (by simp) (by intro index within _; simp)
  have quotientEqual := congrArg Prod.fst equal
  have remainderEqual := congrArg Prod.snd equal
  exact Prod.ext (congrArg (normalizeFieldArray p) quotientEqual) remainderEqual

theorem quotient_length_bound (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) :
    (execute p initial input lead inverseLead inverseLaw).quotient.length ≤ input.length := by
  have length := SchoofDivisionLoopWork.quotient_length p initial lead inverseLead inverseLaw
    (normalizeFieldArray p input) (List.replicate ((normalizeFieldArray p input).length-initial.length) (0:Int))
    (by simp) (by intro index within _; simp)
  have normalized := normalizeFieldArray_length_le p input
  simp only [List.length_replicate] at length
  change (execute p initial input lead inverseLead inverseLaw).quotient.length =
    (normalizeFieldArray p input).length-initial.length at length
  omega

theorem quotient_canonical (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) :
    Canonical p (execute p initial input lead inverseLead inverseLaw).quotient := by
  apply SchoofDivisionLoopWork.quotient_canonical
  intro value member
  have zero : value = 0 := List.mem_replicate.mp member |>.2
  rw [zero]
  exact ⟨le_refl _,by exact_mod_cast (Fact.out : Nat.Prime p).pos⟩

theorem cost_bound (p bits inputBits : Nat) [Fact (Nat.Prime p)] (within : p<2^bits)
    (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1)
    (bounded : ∀ value ∈ input, value.natAbs.size ≤ inputBits)
    (divisorValid : Canonical p (initial ++ [lead])) (inverseValid : Cell p inverseLead) :
    cost p initial input lead inverseLead inverseLaw ≤ budget bits inputBits input.length initial.length := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have leadValid := divisorValid lead (List.mem_append_right _ (List.mem_singleton_self _))
  have leadBound : lead.toNat ≤ p := by have small := cell_nat_abs p lead leadValid; omega
  have inverseBound := EuclidInverseWork.wrapper_cost_bound lead.toNat p bits positive leadBound within
  have preparedBound := normalizeFieldArray_length_le p input
  have initialCost := normalization_pointwise p bits inputBits within input bounded
  have initialTrim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p input)
  rw [show (reduceIntegerCoefficients p input).length = input.length by simp [reduceIntegerCoefficients]] at initialTrim
  have quotientBound := quotient_length_bound p initial input lead inverseLead inverseLaw
  have quotientValid := quotient_canonical p initial input lead inverseLead inverseLaw
  have finalCost := normalization_canonical p bits within _ quotientValid
  have finalTrim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p
    (execute p initial input lead inverseLead inverseLaw).quotient)
  rw [show (reduceIntegerCoefficients p (execute p initial input lead inverseLead inverseLaw).quotient).length =
    (execute p initial input lead inverseLead inverseLaw).quotient.length by simp [reduceIntegerCoefficients]] at finalTrim
  have core := SchoofDivisionLoopWork.cost_bound p initial lead inverseLead inverseLaw bits within
    (normalizeFieldArray p input) (List.replicate ((normalizeFieldArray p input).length-initial.length) (0:Int))
    (by simp) (by intro index within _; simp) (normalized_canonical p positive input) divisorValid inverseValid
  change (execute p initial input lead inverseLead inverseLaw).cost ≤ _ at core
  have lengthDifference : (normalizeFieldArray p input).length-initial.length ≤ input.length-initial.length := Nat.sub_le_sub_right preparedBound _
  have rowProduct := Nat.mul_le_mul_right (SchoofDivisionLoopWork.perRowBudget bits initial.length) lengthDifference
  have quotientProduct := Nat.mul_le_mul_right ((2*bits+1)^2+2) quotientBound
  unfold cost budget
  dsimp only
  simp only [Nat.mul_add] at *
  omega

theorem manual_route (p bits inputBits : Nat) [Fact (Nat.Prime p)] (within : p<2^bits)
    (initial input : List Int) (lead : Int) (nonzero : (lead : ZMod p) ≠ 0)
    (bounded : ∀ value ∈ input, value.natAbs.size ≤ inputBits)
    (divisorValid : Canonical p (initial ++ [lead])) :
    ∃ inverse, manualInverseInt p lead = some inverse ∧
      ∃ inverseLaw : (lead : ZMod p)*(inverse : ZMod p)=1,
        result p initial input lead inverse inverseLaw = sourceDivisionResult p initial input lead inverse inverseLaw ∧
        cost p initial input lead inverse inverseLaw ≤ budget bits inputBits input.length initial.length := by
  obtain ⟨inverse,found,law⟩ := manualInverseInt_correct p lead nonzero
  exact ⟨inverse,found,law,result_exact p initial input lead inverse law,
    cost_bound p bits inputBits within initial input lead inverse law bounded divisorValid
      (manual_inverse_canonical p (Fact.out : Nat.Prime p).pos lead inverse found)⟩

end Cryptopals.SchoofDivisionWrapperWork
