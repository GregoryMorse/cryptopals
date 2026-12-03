import ConcreteCyclicCoordinate61
import ConcreteDuplicateECDSA61Arithmetic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.Concrete61ScalarCoefficients

open ConcreteCurve ConcreteCyclicCoordinate61
open ConcreteDuplicateECDSA61Arithmetic

theorem fixed_coefficients :
    ((hash : Scalar) * (s : Scalar)⁻¹) = (u₁ : Scalar) ∧
    ((r : Scalar) * (s : Scalar)⁻¹) = (u₂ : Scalar) := by
  decide +kernel

end Cryptopals.Concrete61ScalarCoefficients
