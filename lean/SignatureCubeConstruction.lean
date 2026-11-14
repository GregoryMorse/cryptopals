import IntegerNewtonRoot
import SignatureForgeryConcrete

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.SignatureCubeConstruction

open SignatureForgery IntegerNewtonRoot

theorem computed_candidate : ceiling (header * scale) 3 = candidate :=
  ceiling_eq_of_bounds _ 3 candidate (by omega) candidate_geometry.1 candidate_geometry.2.1

theorem computed_candidate_in_range : ceiling (header * scale) 3 < modulus := by
  rw [computed_candidate]
  exact candidate_geometry.2.2.2.2

theorem constructed_prefix_accepted : PrefixWindow header scale ((ceiling (header * scale) 3) ^ 3 % modulus) := by
  rw [computed_candidate]
  exact concrete_prefix_accepted

theorem constructed_strict_rejected : (ceiling (header * scale) 3) ^ 3 % modulus ≠ strictBlock := by
  rw [computed_candidate]
  exact concrete_strict_rejected

end Cryptopals.SignatureCubeConstruction
