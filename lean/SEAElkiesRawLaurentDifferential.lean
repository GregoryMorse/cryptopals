import SEAElkiesRawLaurentCurve
import SEAElkiesRawInvariantDensity

set_option autoImplicit false

/-! Algebraic Laurent transport of the raw differential density. The final
step still needs a derivation on the Laurent completion compatible with
power-series differentiation; that compatibility is kept explicit. -/
namespace Cryptopals.SEAElkiesRawLaurentDifferential

open SEAElkiesRawFormalEquation SEAElkiesRawInvariantDensity
open SEAElkiesRawLaurentCurve SEAElkiesRawDifferentialAlgebra

theorem raw_laurent_density_identity
    {F : Type*} [Field F] (a b : F) (h2 : (2 : F) ≠ 0) :
    (HahnSeries.C (2 : F) * rawU a b) *
        (rawDensity a b : LaurentSeries F) =
      HahnSeries.C (2 : F) * rawU a b +
        rawS F *
          ((PowerSeries.derivative (shortFormalCurve a b).formalU) :
            LaurentSeries F) := by
  have eq := raw_density_identity a b h2
  dsimp only at eq
  have mapped := congrArg
    (fun q : PowerSeries F => (q : LaurentSeries F)) eq
  simpa [rawU, rawS, PowerSeries.coe_add, PowerSeries.coe_mul,
    PowerSeries.coe_C, PowerSeries.coe_X] using mapped

end Cryptopals.SEAElkiesRawLaurentDifferential
