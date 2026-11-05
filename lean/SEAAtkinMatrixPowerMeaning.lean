import SEAAtkinMatrixPowerWork
import SEAAtkinMatrixMeaning
import SEAShortBinaryPowerMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Atkin's actual integer loop denotes a matrix power in its original
operand order. Canonical outputs give literal cross-host agreement. -/
namespace Cryptopals.SEAAtkinMatrixPowerMeaning

open SEAAtkinMatrixWork (Value Canonical)
open SEAAtkinMatrixPowerWork SEAAtkinMatrixMeaning

theorem identity_field (p : Nat) : denote p identity=1 := by
  ext i j
  fin_cases i <;> fin_cases j <;> simp [denote,identity,SEAAtkinCompanion.matrix]

theorem compute_field (csharp : Bool) (p exponent : Nat) (positive : 0<p) (base : Value) :
    denote p (compute csharp p base exponent).value=denote p base^exponent := by
  change denote p (SEAShortBinaryPowerWork.loop (multiply csharp p) exponent identity base).value=_
  rw [SEAShortBinaryPowerMeaning.loop_meaning (multiply csharp p) (denote p)
    (SEAAtkinMatrixMeaning.multiplication csharp p positive) exponent identity base,identity_field,one_mul]

theorem host_agreement (p exponent : Nat) (positive : 0<p) (base : Value) :
    (compute false p base exponent).value=(compute true p base exponent).value := by
  have same : (fun left right : Value => (multiply false p left right).value)=
      (fun left right : Value => (multiply true p left right).value) := by
    funext left right
    exact SEAAtkinMatrixWork.host_agreement p positive left right
  change (SEAShortBinaryPowerWork.loop (multiply false p) exponent identity base).value=
    (SEAShortBinaryPowerWork.loop (multiply true p) exponent identity base).value
  rw [SEAShortBinaryPowerWork.erases (multiply false p) _ (by intros; rfl),
      SEAShortBinaryPowerWork.erases (multiply true p) _ (by intros; rfl),same]

theorem canonical_power_unique (csharp : Bool) (p exponent : Nat) (large : 1<p) (base answer : Value)
    (canonical : Canonical p answer) (meaning : denote p answer=denote p base^exponent) :
    (compute csharp p base exponent).value=answer :=
  canonical_injective p _ answer (SEAAtkinMatrixPowerWork.result_canonical csharp p exponent large base) canonical
    ((compute_field csharp p exponent (by omega) base).trans meaning.symm)

end Cryptopals.SEAAtkinMatrixPowerMeaning
