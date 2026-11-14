import CurveArithmeticPowerModel
import SEAFieldInverseWork
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

/-! Concrete scalar conversions in the manual squared-bit work model.
All constants are universal and valid from size zero. Rejection and
noninvertibility are included; these are not native timing statements. -/
namespace Cryptopals.CurveArithmeticScalarModel

theorem common_charge (left right : Int) :
    SchoofCrtStepWork.charge left right=SchoofSchoolbookWork.charge left right := rfl

theorem charge_bound (left right : Int) (size : Nat)
    (hl : left.natAbs.size ≤ size) (hr : right.natAbs.size ≤ size) :
    SchoofCrtStepWork.charge left right ≤ 4*(size+1)^2 := by
  have raw := SchoofCrtStepWork.charge_bound left right size hl hr
  nlinarith

theorem normalization_bound (p input size : Nat) (field : p.size ≤ size) (raw : input ≤ size) :
    SEAFieldScalarWork.normalizeBudget p input ≤ 53*(size+1)^2 := by
  have bound : SEAFieldScalarWork.normalizeBudget p input ≤ 3*(2*(size+size+1)+1)^2+5 := by
    unfold SEAFieldScalarWork.normalizeBudget
    gcongr
  nlinarith

theorem euclid_round_bound (bits size : Nat) (within : bits ≤ size) :
    EuclidInverseWork.roundBudget bits ≤ 36*(size+1)^2 := by
  have bound : EuclidInverseWork.roundBudget bits ≤ 6*(2*size+1)^2+12 := by
    unfold EuclidInverseWork.roundBudget
    gcongr
  nlinarith

theorem euclid_bound (bits size : Nat) (within : bits ≤ size) :
    EuclidInverseWork.budget bits ≤ 73*(size+1)^3 := by
  have bound : EuclidInverseWork.budget bits ≤ (2*size+1)*(6*(2*size+1)^2+12)+1 := by
    unfold EuclidInverseWork.budget EuclidInverseWork.roundBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem inverse_wrapper_bound (bits size : Nat) (within : bits ≤ size) :
    EuclidInverseWork.inverseBudget bits ≤ 108*(size+1)^3 := by
  have core := euclid_bound bits size within
  have square : (2*bits+1)^2 ≤ (2*size+1)^2 := by gcongr
  unfold EuclidInverseWork.inverseBudget
  nlinarith [Nat.zero_le (size^3)]

theorem crt_inverse_bound (input bits size : Nat) (raw : input ≤ size) (field : bits ≤ size) :
    SchoofCrtInverseWork.budget input bits ≤ 108*(size+1)^3 := by
  have core := euclid_bound bits size field
  have first : (input+bits+1)^2 ≤ (2*size+1)^2 := by gcongr; omega
  have second : (2*bits+1)^2 ≤ (2*size+1)^2 := by gcongr
  unfold SchoofCrtInverseWork.budget
  nlinarith [Nat.zero_le (size^3)]

theorem signed_inverse_bound (p input size : Nat) (field : p.size ≤ size) (raw : input ≤ size) :
    SEAFieldInverseWork.budget p input ≤ 209*(size+1)^3 := by
  have core := euclid_bound p.size size field
  have first := normalization_bound p input size field raw
  have second := normalization_bound p p.size size field field
  have guards : (2*(p.size+1)+1)^2 ≤ (2*(size+1)+1)^2 := by gcongr
  unfold SEAFieldInverseWork.budget
  nlinarith [Nat.zero_le (size^3)]

theorem field_operation_bound (p bits size : Nat) (field : p.size ≤ size) (raw : bits ≤ size) :
    SEAFieldScalarWork.budget p bits ≤ 120*(size+1)^2 := by
  have bound : SEAFieldScalarWork.budget p bits ≤
      (2*size+1)^2+(3*(2*((2*size+1)+size+1)+1)^2+5)+3 := by
    unfold SEAFieldScalarWork.budget SEAFieldScalarWork.normalizeBudget
    gcongr
  nlinarith

theorem normalized_actual_cost (host : Bool) (p size : Nat) (value : Int)
    (positive : 0 < p) (field : p.size ≤ size) (raw : value.natAbs.size ≤ size) :
    SEAFieldScalarWork.normalizeCost host p value ≤ 53*(size+1)^2 :=
  (SEAFieldScalarWork.normalize_complete_cost host p size positive value raw).trans
    (normalization_bound p size size field (Nat.le_refl _))

theorem inverse_actual_cost (host : Bool) (p size : Nat) (value : Int)
    (field : p.size ≤ size) (raw : value.natAbs.size ≤ size) :
    (SEAFieldInverseWork.compute host p value).work ≤ 209*(size+1)^3 :=
  (SEAFieldInverseWork.complete_cost host p size value raw).trans
    (signed_inverse_bound p size size field (Nat.le_refl _))

end Cryptopals.CurveArithmeticScalarModel
