import SEAElkiesInvariantXUnit
import SEAElkiesReparameterizedEvenUnit

set_option autoImplicit false

/-! The genuine normalized x-coordinate in the invariant parameter,
compressed from even `z`-powers to the SEA host's `t=z²` indexing. The
remaining host-refinement theorem must identify this series with `wpUnit`
computed from the source curve's accepted coefficient stream. -/
namespace Cryptopals.SEAElkiesActualWpUnit

open SEAElkiesInvariantXUnit SEAElkiesReparameterizedEvenUnit
open SEAElkiesFiniteInvariantParameter SEAElkiesEvenParameter

noncomputable def actualWpUnit
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) : PowerSeries F :=
  evenCompression (invariantXUnit a b limit positive)

theorem actual_wp_unit_lift
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    evenSubstitution (actualWpUnit a b limit positive) =
      invariantXUnit a b limit positive :=
  even_compression_reconstruction _ h2
    (invariant_x_unit_even a b limit h2 positive)

theorem actual_wp_unit_constant
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    PowerSeries.constantCoeff (actualWpUnit a b limit positive) = 1 := by
  simp [actualWpUnit, evenCompression,
    invariant_x_unit_constant a b limit positive]

end Cryptopals.SEAElkiesActualWpUnit
