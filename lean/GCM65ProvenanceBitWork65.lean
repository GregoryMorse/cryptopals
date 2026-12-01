import GCM65LowbitWork65

set_option autoImplicit false

namespace Cryptopals.GCM65ProvenanceBitWork65

open Cryptopals.GCM65LowbitWork65

/-- The full-rank homogeneous certificate replays each provenance mask as
XORs of at most 2,176-bit source rows. -/
def provenanceXorBitUnits (masks : Fin 2176 → Nat) : Nat :=
  2176 * provenanceVisits masks

theorem provenance_xor_bit_units_cap (masks : Fin 2176 → Nat) :
    provenanceXorBitUnits masks ≤ 10303307776 := by
  have visitsBound := provenance_visits_cap masks
  unfold provenanceXorBitUnits
  omega

end Cryptopals.GCM65ProvenanceBitWork65
