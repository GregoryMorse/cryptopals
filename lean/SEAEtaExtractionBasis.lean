import SEAEtaExtractionSemantics
import SEAEtaJBasisSemantics

set_option autoImplicit false

/-! Actual computed j-basis operands for complete extraction.  Dimensions,
raw leading ones, heights and formal coefficients come from the prepared
basis itself.  No supplied coefficient table or computed-answer bound is
used.  `data` is a view of the retained matrix, not another preparation. -/
namespace Cryptopals.SEAEtaExtractionBasis

open SEASeriesReductionWork SEASeriesStreams

def data (context : Context) (precision maxDegree degree n : Nat) : Int :=
  (((SEAEtaJBasisWork.compute context precision maxDegree).rows).getD degree []).getD n 0

theorem entry (context : Context) (precision maxDegree degree n : Nat) (reached : degree ≤ maxDegree) :
    data context precision maxDegree degree n=(SEAEtaJBasisWork.entry context precision degree).values.getD n 0 := by
  unfold data
  rw [SEAEtaJBasisWork.row_entry context precision maxDegree degree reached]

theorem allocated_row_length (context : Context) (precision maxDegree degree : Nat)
    (positive : 0 < precision) (reached : degree ≤ maxDegree) :
    ((SEAEtaJBasisWork.compute context precision maxDegree).rows.getD degree []).length=precision := by
  rw [SEAEtaJBasisWork.row_entry context precision maxDegree degree reached]
  exact SEAEtaJBasisWork.entry_length context precision degree positive

theorem raw_leading_one (context : Context) (precision maxDegree degree : Nat)
    (positive : 0 < precision) (reached : degree ≤ maxDegree) : data context precision maxDegree degree 0=1 := by
  rw [entry context precision maxDegree degree 0 reached]
  exact SEAEtaJBasisWork.entry_one context precision degree positive

theorem original_input_bounds (context : Context) (precision maxDegree degree n : Nat)
    (positive : 0 < precision) (reached : degree ≤ maxDegree) :
    (data context precision maxDegree degree n).natAbs.size ≤ SEAEtaJBasisWork.commonBits context precision maxDegree := by
  rw [entry context precision maxDegree degree n reached]
  exact (getD_bits _ _ n (SEAEtaJBasisWork.entry_bounds context precision degree positive)).trans
    (SEAEtaJBasisWork.common_covers context precision degree maxDegree reached)

theorem native_reads (context : Context) (precision maxDegree degree n : Nat)
    (positive : 0 < precision) (reached : degree ≤ maxDegree) (inside : n < precision) :
    degree < (SEAEtaJBasisWork.compute context precision maxDegree).rows.length ∧
      n < ((SEAEtaJBasisWork.compute context precision maxDegree).rows.getD degree []).length := by
  rw [SEAEtaJBasisWork.row_count,allocated_row_length context precision maxDegree degree positive reached]
  omega

variable {R : Type*} [CommRing R]

theorem formal_unit :
    SEAEtaFormalLaurent.formalPower (SEAEtaJUnit.jUnitCoefficient (R := R))=SEAEtaJUnit.jUnitFormal := by
  ext n
  simp only [SEAEtaFormalLaurent.formalPower,PowerSeries.coeff_mk,SEAEtaJUnit.j_unit_formal_coefficient]

theorem formal_basis (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value) (precision maxDegree weight : Nat)
    (positive : 0 < precision) (reached : weight ≤ maxDegree) :
    SEAEtaExtractionSemantics.BasisAgrees f (SEAEtaJUnit.jUnitCoefficient (R := R))
      (data context precision maxDegree) precision weight := by
  intro degree within n inside
  have value := SEAEtaJBasisSemantics.matrix_coefficient f context preserves precision maxDegree degree n
    positive (within.trans reached) inside
  rw [SEAEtaPowerStreams.power_stream_coefficient,formal_unit]
  exact value

theorem integer_basis (context : Context) (precision maxDegree weight : Nat)
    (mode : context.modulus=none) (positive : 0 < precision) (reached : weight ≤ maxDegree) :
    SEAEtaExtractionSemantics.BasisAgrees (RingHom.id Int) (SEAEtaJUnit.jUnitCoefficient (R := Int))
      (data context precision maxDegree) precision weight :=
  formal_basis (RingHom.id Int) context (integer_normalization context mode) precision maxDegree weight positive reached

theorem modular_basis (context : Context) (precision maxDegree weight p : Nat)
    (mode : context.modulus=some p) (positive : 0 < precision) (reached : weight ≤ maxDegree) :
    SEAEtaExtractionSemantics.BasisAgrees (Int.castRingHom (ZMod p)) (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
      (data context precision maxDegree) precision weight :=
  formal_basis (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) precision maxDegree weight positive reached

end Cryptopals.SEAEtaExtractionBasis
