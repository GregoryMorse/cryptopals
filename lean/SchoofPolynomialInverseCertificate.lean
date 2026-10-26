import SchoofPolynomialEuclidWork

set_option autoImplicit false

/-! Algebraic completeness of the generated extended-Euclid terminal
test and both literal final source checks, for canonical nonmonic as
well as monic positive-degree moduli. -/
namespace Cryptopals.SchoofPolynomialInverseCertificate

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialEuclidExecution SchoofPolynomialEuclidWork

variable (p : Nat) [Fact (Nat.Prime p)]

theorem singleton_nonzero (values : List Int) (canonical : normalizeFieldArray p values = values)
    (singleton : values.length=1) : ∃ lead, values=[lead] ∧ Cell p lead ∧ (lead : ZMod p) ≠ 0 := by
  cases values with
  | nil => simp at singleton
  | cons lead rest =>
      have empty : rest=[] := List.eq_nil_of_length_eq_zero (by simp only [List.length_cons] at singleton; omega)
      subst rest
      have nonzero := normalizeFieldArray_lead_nonzero p [lead] (by rw [canonical]; simp)
      have cell := canonical_cells p (Fact.out : Nat.Prime p).pos [lead] canonical lead List.mem_cons_self
      exact ⟨lead,rfl,cell,by simpa only [canonical,List.getLast_singleton] using nonzero⟩

theorem unit_iff_singleton (values : List Int) (canonical : normalizeFieldArray p values = values) :
    IsUnit (fromCoefficients (castCoefficients p values)) ↔ values.length=1 := by
  constructor
  · intro unit
    obtain ⟨lead,same,nonzero⟩ := SchoofInverseBridge.canonical_unit_array_singleton p values canonical unit
    simp only [same,List.length_singleton]
  · intro singleton
    obtain ⟨lead,same,cell,nonzero⟩ := singleton_nonzero p values canonical singleton
    rw [same]
    simpa only [castCoefficients,fromCoefficients_cons,fromCoefficients_empty,mul_zero,add_zero] using
      (Polynomial.isUnit_C.mpr (isUnit_iff_ne_zero.mpr nonzero))

theorem generated_terminal_iff_unit (skip : Bool) (modulus value : List Int)
    (modulusCanonical : normalizeFieldArray p modulus = modulus)
    (valueCanonical : normalizeFieldArray p value = value) :
    (run skip p modulus value [] [1] valueCanonical).finalR.length=1 ↔
      sourceMonicGcd p value modulus = [1] := by
  have canonical := final_canonical skip p modulus value [] [1] valueCanonical modulusCanonical
  rw [← unit_iff_singleton p _ canonical,← gcd_correct skip p modulus value [] [1] valueCanonical]
  have first := sourceMonicGcd_eq_one_iff_gcd_isUnit p value modulus
  have symmetric : IsUnit (EuclideanDomain.gcd (fromCoefficients (castCoefficients p value)) (fromCoefficients (castCoefficients p modulus))) ↔
      IsUnit (EuclideanDomain.gcd (fromCoefficients (castCoefficients p modulus)) (fromCoefficients (castCoefficients p value))) := by
    constructor <;> intro unit <;> exact EuclideanDomain.gcd_isUnit_iff.mpr (EuclideanDomain.gcd_isUnit_iff.mp unit).symm
  exact symmetric.trans first.symm

theorem generated_coefficient (skip : Bool) (modulus value : List Int)
    (valueCanonical : normalizeFieldArray p value = value) :
    let report := run skip p modulus value [] [1] valueCanonical
    fromCoefficients (castCoefficients p modulus) ∣ fromCoefficients (castCoefficients p report.finalR) -
      fromCoefficients (castCoefficients p report.finalC)*fromCoefficients (castCoefficients p value) := by
  apply (trace_generated skip p modulus value [] [1] valueCanonical).coefficient_invariant p
  · simp [castCoefficients,fromCoefficients_empty]
  · simp [castCoefficients,fromCoefficients_cons,fromCoefficients_empty]

theorem scaled_inverse_certificate (initial value finalC : List Int) (modulusLead modulusInverse gcdLead gcdInverse : Int)
    (modulusLaw : (modulusLead : ZMod p)*(modulusInverse : ZMod p)=1)
    (gcdLaw : (gcdLead : ZMod p)*(gcdInverse : ZMod p)=1)
    (invariant : fromCoefficients (castCoefficients p (initial ++ [modulusLead])) ∣
      fromCoefficients (castCoefficients p [gcdLead])-
        fromCoefficients (castCoefficients p finalC)*fromCoefficients (castCoefficients p value)) :
    let scaled := multiplyIntegerLoops p finalC [gcdInverse]
    let result := (sourceDivisionResult p initial scaled modulusLead modulusInverse modulusLaw).2
    ∃ quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p result) =
        fromCoefficients (castCoefficients p (initial ++ [modulusLead]))*quotient+1 := by
  let m := fromCoefficients (castCoefficients p (initial ++ [modulusLead]))
  let v := fromCoefficients (castCoefficients p value)
  let c := fromCoefficients (castCoefficients p finalC)
  let scaled := multiplyIntegerLoops p finalC [gcdInverse]
  let result := (sourceDivisionResult p initial scaled modulusLead modulusInverse modulusLaw).2
  have scaleMeaning : fromCoefficients (castCoefficients p scaled) = c*Polynomial.C (gcdInverse : ZMod p) := by
    simp [scaled,c,multiplyIntegerLoops_correct,castCoefficients,fromCoefficients_cons,fromCoefficients_empty]
  have scalarInverse : Polynomial.C (gcdLead : ZMod p)*Polynomial.C (gcdInverse : ZMod p)=1 := by
    rw [← map_mul,gcdLaw,map_one]
  obtain ⟨oldWitness,oldEquation⟩ := invariant
  have scaledEquation : 1-v*fromCoefficients (castCoefficients p scaled) =
      m*(oldWitness*Polynomial.C (gcdInverse : ZMod p)) := by
    rw [scaleMeaning]
    simp only [castCoefficients,fromCoefficients_cons,fromCoefficients_empty,mul_zero,add_zero] at oldEquation
    change Polynomial.C (gcdLead : ZMod p)-c*v = m*oldWitness at oldEquation
    linear_combination oldEquation*Polynomial.C (gcdInverse : ZMod p)-scalarInverse
  have reducedEquation := (sourceDivisionResult_certificate p initial scaled modulusLead modulusInverse modulusLaw).1
  change fromCoefficients (castCoefficients p result)+m*fromCoefficients
    (castCoefficients p (sourceDivisionResult p initial scaled modulusLead modulusInverse modulusLaw).1) =
      fromCoefficients (castCoefficients p scaled) at reducedEquation
  refine ⟨-v*fromCoefficients (castCoefficients p (sourceDivisionResult p initial scaled modulusLead modulusInverse modulusLaw).1)-
    oldWitness*Polynomial.C (gcdInverse : ZMod p),?_⟩
  change v*fromCoefficients (castCoefficients p result) = _
  linear_combination v*reducedEquation-scaledEquation

theorem one_mod_parent (initial : List Int) (lead : Int) (positive : 0 < initial.length)
    (canonical : normalizeFieldArray p (initial ++ [lead]) = initial ++ [lead]) :
    (1 : Polynomial (ZMod p)) % fromCoefficients (castCoefficients p (initial ++ [lead])) = 1 := by
  let parent := initial ++ [lead]
  have nonempty : normalizeFieldArray p parent ≠ [] := by rw [canonical]; simp
  have nonzero : fromCoefficients (castCoefficients p parent) ≠ 0 := by
    intro zero
    exact nonempty ((normalizeFieldArray_eq_nil_iff_polynomial_zero p parent).mpr zero)
  have degree := normalizeFieldArray_natDegree p parent nonempty
  rw [canonical] at degree
  have positiveDegree : (0 : WithBot Nat)<(fromCoefficients (castCoefficients p parent)).degree := by
    rw [Polynomial.degree_eq_natDegree nonzero,degree]
    simp only [List.length_append,List.length_singleton,Nat.add_sub_cancel]
    exact_mod_cast positive
  apply (Polynomial.mod_eq_self_iff nonzero).mpr
  simpa only [Polynomial.degree_one] using positiveDegree

theorem remainder_one (initial value result : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) (positive : 0 < initial.length)
    (canonical : normalizeFieldArray p (initial ++ [lead]) = initial ++ [lead])
    (certificate : ∃ quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p result) =
        fromCoefficients (castCoefficients p (initial ++ [lead]))*quotient+1) :
    (sourceDivisionResult p initial (multiplyIntegerLoops p value result) lead inverse law).2 = [1] := by
  obtain ⟨quotient,equation⟩ := certificate
  have difference : fromCoefficients (castCoefficients p (initial ++ [lead])) ∣
      fromCoefficients (castCoefficients p (multiplyIntegerLoops p value result))-1 := by
    refine ⟨quotient,?_⟩
    rw [multiplyIntegerLoops_correct,equation]
    ring
  have one : fromCoefficients (castCoefficients p
      (sourceDivisionResult p initial (multiplyIntegerLoops p value result) lead inverse law).2) = 1 := by
    rw [sourceDivisionResult_polynomial_mod,Polynomial.mod_eq_of_dvd_sub difference,one_mod_parent p initial lead positive canonical]
  have array := (normalizeFieldArray_eq_one_iff_polynomial_one p _).mpr one
  rw [sourceDivisionResult_remainder_canonical] at array
  exact array

theorem reconstruction_literal (initial product : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1)
    (canonical : normalizeFieldArray p product = product) :
    let division := sourceDivisionResult p initial product lead inverse law
    sourceIntegerAdd p (multiplyIntegerLoops p division.1 (initial ++ [lead])) division.2 = product := by
  have equation := (sourceDivisionResult_certificate p initial product lead inverse law).1
  have polynomial : fromCoefficients (castCoefficients p (sourceIntegerAdd p
      (multiplyIntegerLoops p (sourceDivisionResult p initial product lead inverse law).1 (initial ++ [lead]))
      (sourceDivisionResult p initial product lead inverse law).2)) = fromCoefficients (castCoefficients p product) := by
    rw [sourceIntegerAdd_correct,multiplyIntegerLoops_correct]
    linear_combination equation
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ product polynomial
  rw [source_add_canonical,canonical] at arrays
  exact arrays

end Cryptopals.SchoofPolynomialInverseCertificate
