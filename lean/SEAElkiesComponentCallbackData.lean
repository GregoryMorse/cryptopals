import SEAElkiesComponentReification
import SchoofSourceSplitSelection

set_option autoImplicit false

/-! A checked split child inherits the original curve's cubic unit
certificate because its modulus divides the original torsion factor.
Canonical source arrays and both manual host norm models can therefore be
constructed for every valid child rather than assumed separately. -/
namespace Cryptopals.SEAElkiesComponentCallbackData

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesArrayReification SEAElkiesComponentReification
open SchoofSourceSplitSelection

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

noncomputable def inheritedQuotient (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (originalQuotient : Polynomial (ZMod p)) :
    Polynomial (ZMod p) :=
  Classical.choose valid.divides * originalQuotient

theorem inherited_cubic_certificate (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (inverseF originalQuotient : Polynomial (ZMod p))
    (originalCertificate : curve * inverseF =
      original * originalQuotient + 1) :
    curve * inverseF = component.modulus *
      inheritedQuotient p original curve component valid
        originalQuotient + 1 := by
  have factor := Classical.choose_spec valid.divides
  calc
    curve * inverseF = original * originalQuotient + 1 :=
      originalCertificate
    _ = (component.modulus * Classical.choose valid.divides) *
          originalQuotient + 1 :=
      congrArg (fun value : Polynomial (ZMod p) =>
        value * originalQuotient + 1) factor
    _ = component.modulus * inheritedQuotient p original curve
          component valid originalQuotient + 1 := by
      simp only [inheritedQuotient]
      ring

theorem source_arrays_cubic_certificate (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (inverseF originalQuotient : Polynomial (ZMod p))
    (originalCertificate : curve * inverseF =
      original * originalQuotient + 1) :
    poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) *
        inheritedQuotient p original curve component valid
          originalQuotient + 1 := by
  simpa only [arrays.curveCorrect, arrays.modulusCorrect] using
    inherited_cubic_certificate p original curve component valid
      inverseF originalQuotient originalCertificate

noncomputable def hostModel (p : Nat) [Fact (Nat.Prime p)]
    (arrays : List Int × List Int) (python : Bool) :
    NormModel p arrays.1 arrays.2 :=
  if python then pythonModel p arrays.1 arrays.2
  else csharpModel p arrays.1 arrays.2

end Cryptopals.SEAElkiesComponentCallbackData
