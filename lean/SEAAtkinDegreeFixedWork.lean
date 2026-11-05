import SEAAtkinDegreePrices
import SEAAtkinGcdCheck

set_option autoImplicit false
set_option Elab.async false

/-! A fresh fixed-point gcd call: negate X anew, padded add, Euclid and
monic normalization, then the literal length-one check. Both initial and
proper-suborder tests use this routine; no cached gcd is substituted. -/
namespace Cryptopals.SEAAtkinDegreeFixedWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SEAAtkinDegreeInput SEAAtkinDegreePrices

structure Report where
  value : List Int
  passed : Bool
  cost : Nat

noncomputable def compute (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) : Report :=
  let negated := SEAElkiesFixedNegationWork.compute host p
  let added := SEAElkiesFixedAddWork.compute host p power negated.value
  let checked := SEAElkiesFixedGcdWork.compute host p input.cells added.value
    (normalized p ell input shape) (SEAElkiesFixedAddWork.output_normalized host p power negated.value)
  ⟨checked.value,decide (checked.value.length=1),negated.work+added.work+checked.work+
    SchoofSchoolbookWork.charge checked.value.length 1+8⟩

def budget (p ell : Nat) : Nat := SEAElkiesFixedNegationWork.budget p+SEAElkiesFixedAddWork.budget p (ell+1)+
  SEAElkiesFixedGcdWork.budget p (ell+2)+natUnit (ell+1)+8

attribute [local irreducible] SEAElkiesFixedNegationWork.compute SEAElkiesFixedNegationWork.budget
attribute [local irreducible] SEAElkiesFixedAddWork.compute SEAElkiesFixedAddWork.budget
attribute [local irreducible] SEAElkiesFixedGcdWork.compute SEAElkiesFixedGcdWork.budget

theorem value_exact (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) : (compute host p ell input shape power).value=sourceMonicGcd p input.cells
      (sourceIntegerAdd p power (sourceIntegerNeg p [0,1])) := by
  change (SEAElkiesFixedGcdWork.compute host p input.cells _ _ _).value=_
  rw [SEAElkiesFixedGcdWork.value_exact,SEAElkiesFixedAddWork.value_exact,SEAElkiesFixedNegationWork.value_exact]

theorem passed_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) : (compute host p ell input shape power).passed=true ↔
      (sourceMonicGcd p input.cells (sourceIntegerAdd p power (sourceIntegerNeg p [0,1]))).length=1 := by
  change decide ((compute host p ell input shape power).value.length=1)=true ↔ _
  rw [decide_eq_true_eq,value_exact]

theorem output_length (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) (level : 1≤ell) (length : power.length≤ell+1) :
    (compute host p ell input shape power).value.length≤ell+2 := by
  have right := SEAElkiesFixedAddWork.output_length host p power (SEAElkiesFixedNegationWork.compute host p).value
  have negated := SEAElkiesFixedNegationWork.output_length host p
  exact SEAElkiesFixedGcdWork.output_length host p (ell+2) input.cells _ _ _ (by rw [shape.1])
    (right.trans (max_le (by omega) (by omega)))

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) (level : 1≤ell) (canonical : Canonical p power) (length : power.length≤ell+1) :
    (compute host p ell input shape power).cost≤budget p ell := by
  have negated := SEAElkiesFixedNegationWork.complete_cost host p
  have negLength := SEAElkiesFixedNegationWork.output_length host p
  have added := SEAElkiesFixedAddWork.complete_cost host p (ell+1) power (SEAElkiesFixedNegationWork.compute host p).value
    canonical (SEAElkiesFixedNegationWork.output_canonical host p) length (by omega)
  have addLength := SEAElkiesFixedAddWork.output_length host p power (SEAElkiesFixedNegationWork.compute host p).value
  have checked := SEAElkiesFixedGcdWork.complete_cost host p (ell+2) (by omega) input.cells _
    (normalized p ell input shape) (SEAElkiesFixedAddWork.output_normalized host p power (SEAElkiesFixedNegationWork.compute host p).value)
    (by rw [shape.1]) (addLength.trans (max_le (by omega) (by omega)))
  have test : SchoofSchoolbookWork.charge (compute host p ell input shape power).value.length (1 : Int)≤natUnit (ell+1) :=
    nat_charge (ell+1) (compute host p ell input shape power).value.length 1
    (by have := output_length host p ell input shape power level length; omega) (by omega)
  change _+_+_+SchoofSchoolbookWork.charge (compute host p ell input shape power).value.length 1+8≤_
  unfold budget
  omega

theorem unit_gcd_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) : (compute host p ell input shape power).passed=true ↔
      IsUnit (EuclideanDomain.gcd (denote p input.cells) (denote p power-X)) := by
  rw [passed_iff,SEAAtkinGcdCheck.source_gcd_length_one_iff_coprime,sourceIntegerAdd_correct,sourceIntegerNeg_correct]
  simp only [denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,
    SchoofTorsionRing.fromCoefficients_empty,Int.cast_zero,Int.cast_one,
    Polynomial.C_0,Polynomial.C_1,mul_zero,add_zero,zero_add,mul_one]
  rw [sub_eq_add_neg]

theorem host_passed_agree (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input)
    (power : List Int) : (compute false p ell input shape power).passed=(compute true p ell input shape power).passed := by
  apply Bool.eq_iff_iff.mpr
  rw [passed_iff,passed_iff]

end Cryptopals.SEAAtkinDegreeFixedWork
