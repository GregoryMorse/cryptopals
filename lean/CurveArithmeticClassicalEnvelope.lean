import CurveArithmeticExpressionEngine
import CurveArithmeticOriginalSizeProfile
import CurveArithmeticPowerModel
import CurveArithmeticScalarModel
import CurveArithmeticPolynomialModel
import CurveArithmeticPowerPrimitives
import CurveArithmeticSubstitutionModel
import CurveArithmeticSeriesModel
import CurveArithmeticGroupModel
import CurveArithmeticReducerModel
import CurveArithmeticClassicalControls
import CurveArithmeticEntryControls
import CurveArithmeticControllerControls
import CurveArithmeticGeneratorControls
import CurveArithmeticAtkinControls
import CurveArithmeticElkiesControls
import CurveArithmeticProgramDependency
import CurveArithmeticContextModel

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000
set_option maxRecDepth 20000

namespace Cryptopals.CurveArithmeticClassicalEnvelope

open CurveArithmeticPowerModel CurveArithmeticExpressionRules CurveArithmeticSizeProfile

def certificate : Certificate (fun coefficient degree =>
    ∀ (host elementary oddOnly : Bool) (p height rounds cap size : Nat),
      p.size ≤ size → height ≤ size → rounds ≤ size → cap ≤ size →
      Bounded (CurveOriginalFinitePrices.classicalPrice host elementary oddOnly p height rounds cap)
        size coefficient degree) := by
  refine ⟨?coefficient, ?degree, ?bound⟩
  case bound =>
    intro host elementary oddOnly p height rounds cap size field raw admission sampler
    arithmetic_bound classical_public_price

theorem price_bound (host elementary oddOnly : Bool) (p height rounds cap size : Nat)
    (field : p.size ≤ size) (raw : height ≤ size) (admission : rounds ≤ size) (sampler : cap ≤ size) :
    CurveOriginalFinitePrices.classicalPrice host elementary oddOnly p height rounds cap ≤
      certificate.coefficient*(size+1)^certificate.degree :=
  certificate.bound host elementary oddOnly p height rounds cap size field raw admission sampler

theorem original_signed_price_bound (host elementary oddOnly : Bool) (p : Nat) (a b : Int) (rounds cap : Nat) :
    CurveOriginalSignedInputs.price host elementary oddOnly p a b rounds cap ≤
      certificate.coefficient*(classicalRadius p (SEAObservationCurveEntry.height p a b) rounds cap+1)^certificate.degree := by
  have fields := classical_fields p (SEAObservationCurveEntry.height p a b) rounds cap
  exact price_bound host elementary oddOnly p (SEAObservationCurveEntry.height p a b) rounds cap _
    fields.1 fields.2.1 fields.2.2.1 fields.2.2.2

end Cryptopals.CurveArithmeticClassicalEnvelope
