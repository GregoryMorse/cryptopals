import SchoofSubtractionRowWork
import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! A division update may multiply a canonical quotient factor by a raw
signed monic-divisor coefficient. Each updated remainder cell is reduced
immediately. Bounds use original raw coefficient heights; divisor cells
are not assumed canonical. -/
namespace Cryptopals.SEABezoutRawRowWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSubtractionRowWork

def updateBudget (fieldBits coefficientBits : Nat) : Nat :=
  3*(2*(fieldBits+coefficientBits+2)+1)^2+7

theorem operations_bounded (p coefficientBits : Nat) (positive : 0<p) (values coefficients : List Int)
    (start : Nat) (lead : Int) (fits : start+coefficients.length ≤ values.length) (valid : Canonical p values)
    (bounded : SEASeriesReductionWork.Bounded coefficients coefficientBits) (leadValid : Cell p lead) :
    ∀ operation ∈ operations p values coefficients start lead fits,
      Cell p operation.value ∧ Cell p operation.lead ∧ operation.coefficient.natAbs.size ≤ coefficientBits := by
  induction coefficients generalizing values start with
  | nil => intro operation member; cases member
  | cons coefficient rest ih =>
      have within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := subtractIntegerCoefficient p values start (lead*coefficient) within
      have remaining : start+1+rest.length ≤ updated.length := by
        simp only [updated,subtractIntegerCoefficient,List.length_set]
        simp only [List.length_cons] at fits
        omega
      have nextValid : Canonical p updated :=
        row_canonical p positive values [coefficient] start lead (by simp only [List.length_singleton]; omega) valid
      intro operation member
      change operation ∈ _ :: operations p updated rest (start+1) lead remaining at member
      rcases List.mem_cons.mp member with same | later
      · subst operation
        exact ⟨get_cell p values start within valid,leadValid,bounded coefficient List.mem_cons_self⟩
      · exact ih updated (start+1) remaining nextValid
          (fun value member => bounded value (List.mem_cons_of_mem coefficient member)) operation later

theorem operation_cost_bound (p fieldBits coefficientBits : Nat) (within : p<2^fieldBits) (operation : Operation)
    (valid : Cell p operation.value ∧ Cell p operation.lead ∧ operation.coefficient.natAbs.size ≤ coefficientBits) :
    operationCost p operation ≤ updateBudget fieldBits coefficientBits := by
  have valueBits : operation.value.natAbs.size ≤ fieldBits := Nat.size_le.mpr
    ((cell_nat_abs p operation.value valid.1).trans within)
  have leadBits : operation.lead.natAbs.size ≤ fieldBits := Nat.size_le.mpr
    ((cell_nat_abs p operation.lead valid.2.1).trans within)
  have productBits := SchoofCrtStepWork.signed_product_bits operation.lead operation.coefficient
    fieldBits coefficientBits leadBits valid.2.2
  have negativeBits : (-(operation.lead*operation.coefficient)).natAbs.size ≤ fieldBits+coefficientBits := by
    simpa only [Int.natAbs_neg] using productBits
  have differenceBits := SEAFieldScalarWork.sum_bits operation.value (-(operation.lead*operation.coefficient))
    (fieldBits+coefficientBits) (by omega) negativeBits
  let bits := fieldBits+coefficientBits+2
  have multiply := SchoofCrtStepWork.charge_bound operation.lead operation.coefficient bits (by dsimp only [bits]; omega) (by dsimp only [bits]; omega)
  have subtract := SchoofCrtStepWork.charge_bound operation.value (operation.lead*operation.coefficient) bits (by dsimp only [bits]; omega) (by dsimp only [bits]; omega)
  have modulo := SchoofCrtStepWork.charge_bound (operation.value-operation.lead*operation.coefficient) p bits
    (by change (operation.value+ -(operation.lead*operation.coefficient)).natAbs.size ≤ bits; dsimp only [bits]; omega)
    (by simp only [Int.natAbs_natCast]; have bound := Nat.size_le.mpr within; dsimp only [bits]; omega)
  change SchoofSchoolbookWork.charge operation.lead operation.coefficient ≤ (2*bits+1)^2 at multiply
  change SchoofSchoolbookWork.charge operation.value (operation.lead*operation.coefficient) ≤ (2*bits+1)^2 at subtract
  change SchoofSchoolbookWork.charge (operation.value-operation.lead*operation.coefficient) p ≤ (2*bits+1)^2 at modulo
  dsimp only [bits] at multiply subtract modulo
  unfold operationCost updateBudget
  omega

theorem row_cost_bound (p fieldBits coefficientBits : Nat) (positive : 0<p) (within : p<2^fieldBits)
    (values coefficients : List Int) (start : Nat) (lead : Int) (fits : start+coefficients.length ≤ values.length)
    (valid : Canonical p values) (bounded : SEASeriesReductionWork.Bounded coefficients coefficientBits) (leadValid : Cell p lead) :
    rowCost p values coefficients start lead fits ≤ coefficients.length*updateBudget fieldBits coefficientBits+1 := by
  have each := operations_bounded p coefficientBits positive values coefficients start lead fits valid bounded leadValid
  have bound := sum_map_bound (operations p values coefficients start lead fits) (operationCost p) (updateBudget fieldBits coefficientBits)
    (fun operation member => operation_cost_bound p fieldBits coefficientBits within operation (each operation member))
  simpa only [rowCost,operation_count] using Nat.add_le_add_right bound 1

end Cryptopals.SEABezoutRawRowWork
