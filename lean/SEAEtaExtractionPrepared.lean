import SEAEtaExtractionRows
import SEAEtaExtractionRowCorrectness
import SEAEtaExtractionBasis

set_option autoImplicit false

/-! One actual j-basis preparation followed by the complete extractor.
All basis dimensions, leading ones and coefficient bounds are derived.
Successful results certify retained finite series only.  Recovering the
actual eta Newton inputs remains a separate caller composition. -/
namespace Cryptopals.SEAEtaExtractionPrepared

open SEASeriesReductionWork SEASeriesStreams SEAEtaJTriangular

abbrev Input := SEAEtaExtractionRows.Input

def compute (context : Context) (inputs : List Input) (precision maxDegree : Nat) : SEAEtaExtractionRows.Report :=
  let prepared := SEAEtaJBasisWork.compute context precision maxDegree
  let made := SEAEtaExtractionRows.compute context (SEAEtaExtractionBasis.data context precision maxDegree) precision inputs
  { made with work := prepared.work+made.work }

def budget (context : Context) (inputs : List Input) (precision maxDegree inputBits : Nat) : Nat :=
  SEAEtaJBasisWork.budget context precision maxDegree+
    SEAEtaExtractionRows.entryBudget context precision inputBits (SEAEtaJBasisWork.commonBits context precision maxDegree) inputs

theorem complete_cost (context : Context) (inputs : List Input) (precision maxDegree inputBits : Nat)
    (enough : maxDegree < precision) (bounded : SEAEtaExtractionRows.InputsBounded inputs precision maxDegree inputBits) :
    (compute context inputs precision maxDegree).work ≤ budget context inputs precision maxDegree inputBits := by
  have prepared := SEAEtaJBasisWork.complete_cost context precision maxDegree (by omega)
  have extracted := SEAEtaExtractionRows.complete_entry_cost context (SEAEtaExtractionBasis.data context precision maxDegree)
    precision maxDegree inputBits (SEAEtaJBasisWork.commonBits context precision maxDegree) inputs enough bounded
    (fun d reached n _ => SEAEtaExtractionBasis.original_input_bounds context precision maxDegree d n (by omega) reached)
  dsimp only [compute,budget]
  omega

theorem first_failure_counts (context : Context) (inputs : List Input) (precision maxDegree row cell : Nat)
    (rejected : (compute context inputs precision maxDegree).failure=some (row,cell)) :
    row < inputs.length ∧ cell < precision ∧
      (compute context inputs precision maxDegree).processed=row+1 ∧
      (compute context inputs precision maxDegree).checked=row*precision+cell+1 ∧
      (compute context inputs precision maxDegree).rows=none := by
  dsimp only [compute,SEAEtaExtractionRows.compute]
  have counted := SEAEtaExtractionRows.first_failure_counts context (SEAEtaExtractionBasis.data context precision maxDegree)
    precision inputs.length inputs 0 row cell rejected
  simpa only [Nat.zero_add,Nat.sub_zero] using counted.2

theorem failure_after_pole (context : Context) (inputs : List Input) (precision maxDegree row cell : Nat)
    (enough : maxDegree < precision) (weights : ∀ input∈inputs,input.weight ≤ maxDegree)
    (rejected : (compute context inputs precision maxDegree).failure=some (row,cell)) :
    ∃ before bad after,inputs=before++bad::after ∧ row=before.length ∧ bad.weight < cell := by
  obtain ⟨before,bad,after,equal,_,failed,position⟩ := SEAEtaExtractionRows.failure_witness context
    (SEAEtaExtractionBasis.data context precision maxDegree) precision inputs.length inputs 0 row cell rejected
  have member : bad∈inputs := by rw [equal]; simp
  have weight := weights bad member
  have heads : ∀ d ≤ bad.weight,SEAEtaExtractionBasis.data context precision maxDegree d 0=1 :=
    fun d within => SEAEtaExtractionBasis.raw_leading_one context precision maxDegree d (by omega) (within.trans weight)
  refine ⟨before,bad,after,equal,?_,?_⟩
  · simpa only [Nat.zero_add] using position
  · exact SEAEtaExtractionRowWork.rejection_after_pole context bad.values _ precision bad.weight cell (by omega) heads failed

variable {R : Type*} [CommRing R]

theorem finite_certificates (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (inputs : List Input) (precision maxDegree : Nat) (enough : maxDegree < precision)
    (weights : ∀ input∈inputs,input.weight ≤ maxDegree)
    (accepted : (compute context inputs precision maxDegree).failure=none) :
    ∀ input∈inputs,
      (∀ n,input.weight < n → f ((SEAEtaExtractionRowWork.core context input.values
        (SEAEtaExtractionBasis.data context precision maxDegree) precision input.weight).coeff n)=0) ∧
      ∀ n < precision,normalizedPolynomialCell (SEAEtaJUnit.jUnitCoefficient (R := R))
        (fun k => f ((SEAEtaExtractionRowWork.core context input.values
          (SEAEtaExtractionBasis.data context precision maxDegree) precision input.weight).coeff k)) input.weight n=f (input.values.getD n 0) := by
  have all := (SEAEtaExtractionRows.accepted_iff context (SEAEtaExtractionBasis.data context precision maxDegree)
    precision inputs.length inputs 0).mp accepted
  intro input member
  have weight := weights input member
  exact SEAEtaExtractionRowCorrectness.finite_certificate f context preserves (SEAEtaJUnit.jUnitCoefficient (R := R))
    input.values (SEAEtaExtractionBasis.data context precision maxDegree) precision input.weight (by omega)
    (SEAEtaExtractionBasis.formal_basis f context preserves precision maxDegree input.weight (by omega) weight) (all input member)

theorem integer_recovery (context : Context) (inputs : List Input) (precision maxDegree : Nat)
    (mode : context.modulus=none) (enough : maxDegree < precision)
    (weights : ∀ input∈inputs,input.weight ≤ maxDegree)
    (representations : ∀ input∈inputs,∃ coefficients : Nat→Int,
      (∀ n,input.weight < n → coefficients n=0) ∧
      ∀ n < precision,normalizedPolynomialCell (SEAEtaJUnit.jUnitCoefficient (R := Int)) coefficients input.weight n=input.values.getD n 0) :
    (compute context inputs precision maxDegree).failure=none := by
  apply (SEAEtaExtractionRows.accepted_iff context (SEAEtaExtractionBasis.data context precision maxDegree)
    precision inputs.length inputs 0).mpr
  intro input member
  obtain ⟨coefficients,future,representation⟩ := representations input member
  have weight := weights input member
  exact SEAEtaExtractionRowCorrectness.accepted_integer context (SEAEtaJUnit.jUnitCoefficient (R := Int)) input.values
    (SEAEtaExtractionBasis.data context precision maxDegree) precision input.weight mode (by omega)
    (SEAEtaExtractionBasis.integer_basis context precision maxDegree input.weight mode (by omega) weight)
    SEAEtaJUnit.j_unit_constant coefficients future representation

theorem modular_recovery (context : Context) (p : Nat) (inputs : List Input) (precision maxDegree : Nat)
    (mode : context.modulus=some p) (enough : maxDegree < precision)
    (weights : ∀ input∈inputs,input.weight ≤ maxDegree)
    (representations : ∀ input∈inputs,∃ coefficients : Nat→ZMod p,
      (∀ n,input.weight < n → coefficients n=0) ∧
      ∀ n < precision,normalizedPolynomialCell (SEAEtaJUnit.jUnitCoefficient (R := ZMod p)) coefficients input.weight n=(input.values.getD n 0 : ZMod p)) :
    (compute context inputs precision maxDegree).failure=none := by
  apply (SEAEtaExtractionRows.accepted_iff context (SEAEtaExtractionBasis.data context precision maxDegree)
    precision inputs.length inputs 0).mpr
  intro input member
  obtain ⟨coefficients,future,representation⟩ := representations input member
  have weight := weights input member
  exact SEAEtaExtractionRowCorrectness.accepted_modular context p (SEAEtaJUnit.jUnitCoefficient (R := ZMod p)) input.values
    (SEAEtaExtractionBasis.data context precision maxDegree) precision input.weight mode (by omega)
    (SEAEtaExtractionBasis.modular_basis context precision maxDegree input.weight p mode (by omega) weight)
    SEAEtaJUnit.j_unit_constant coefficients future representation

end Cryptopals.SEAEtaExtractionPrepared
