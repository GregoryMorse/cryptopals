import ConcreteFault66CurveProbe
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The current variable-width, zero-separated fault payload is not
injective on arbitrary coordinate tuples. This does not assert that either
tuple is a valid point on the challenge curve. It prevents using a generic
serialization-injectivity lemma to transfer random-oracle independence from
point pairs to the actual SHA-256 byte payload. -/
namespace Cryptopals.Fault66PayloadAmbiguity

open Cryptopals.ConcreteFault66CurveProbe

theorem distinct_coordinate_tuples :
    (1, 0, 4, 256) ≠ (256, 4, 1, 0) := by decide

theorem variable_width_pair_collision :
    encodePair 1 0 4 256 = encodePair 256 4 1 0 := by decide

theorem collision_bytes :
    encodePair 1 0 4 256 =
      [0x04, 0x01, 0x00, 0x00, 0x04, 0x00, 0x04, 0x01, 0x00] := by
  decide

end Cryptopals.Fault66PayloadAmbiguity
