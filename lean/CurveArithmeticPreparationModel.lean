import CurveArithmeticExpressionEngine
import CurveArithmeticGeneratorControls
import CurveArithmeticSeriesModel
import CurveGeneratorPreparationPrices

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 4000000
set_option maxRecDepth 20000

/-! Once-proved conversions for whole quotient and j-basis preparation.
The uniform witnesses precede every input quantifier. These interfaces
avoid repeatedly expanding the same series preparation at deeply nested
original-input arguments; the actual source prices remain unchanged. -/
namespace Cryptopals.CurveArithmeticPreparationModel

open CurveArithmeticPowerModel CurveArithmeticExpressionRules

def quotientCertificate : Certificate (fun coefficient degree =>
    ∀ (field level verification size : Nat), field ≤ size → level ≤ size → verification ≤ size →
      Bounded (CurveGeneratorPreparationPrices.quotientPrice field level verification) size coefficient degree) := by
  refine ⟨?coefficient, ?degree, ?bound⟩
  case bound =>
    intro field level verification size hf hl hv
    arithmetic_bound preparation_quotient

theorem quotient_bound (field level verification size : Nat)
    (hf : field ≤ size) (hl : level ≤ size) (hv : verification ≤ size) :
    Bounded (CurveGeneratorPreparationPrices.quotientPrice field level verification)
      size quotientCertificate.coefficient quotientCertificate.degree :=
  quotientCertificate.bound field level verification size hf hl hv

def jUnitCertificate : Certificate (fun coefficient degree =>
    ∀ (field level verification size : Nat), field ≤ size → level ≤ size → verification ≤ size →
      Bounded (CurveGeneratorPreparationPrices.jUnitPrice field level verification) size coefficient degree) := by
  refine ⟨?coefficient, ?degree, ?bound⟩
  case bound =>
    intro field level verification size hf hl hv
    arithmetic_bound preparation_j_unit

theorem j_unit_bound (field level verification size : Nat)
    (hf : field ≤ size) (hl : level ≤ size) (hv : verification ≤ size) :
    Bounded (CurveGeneratorPreparationPrices.jUnitPrice field level verification)
      size jUnitCertificate.coefficient jUnitCertificate.degree :=
  jUnitCertificate.bound field level verification size hf hl hv

def basisCertificate : Certificate (fun coefficient degree =>
    ∀ (field level verification size : Nat), field ≤ size → level ≤ size → verification ≤ size →
      Bounded (CurveGeneratorPreparationPrices.basisPrice field level verification) size coefficient degree) := by
  refine ⟨?coefficient, ?degree, ?bound⟩
  case bound =>
    intro field level verification size hf hl hv
    arithmetic_bound preparation_basis

theorem basis_bound (field level verification size : Nat)
    (hf : field ≤ size) (hl : level ≤ size) (hv : verification ≤ size) :
    Bounded (CurveGeneratorPreparationPrices.basisPrice field level verification)
      size basisCertificate.coefficient basisCertificate.degree :=
  basisCertificate.bound field level verification size hf hl hv

end Cryptopals.CurveArithmeticPreparationModel
