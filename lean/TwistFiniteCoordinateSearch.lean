import Std

set_option autoImplicit false

/-! The hosts' exact-order coordinate search visits each field residue once,
starting at an arbitrary offset. A previously certified probe therefore
prevents the new finite loop from exhausting the published factor searches. -/
namespace Cryptopals.TwistFiniteCoordinateSearch

def scan (field start : Nat) (accept : Nat → Bool) : Option Nat :=
  ((List.range field).map (fun offset => (start + offset) % field)).find? accept

theorem scan_isSome_of_witness (field start offset : Nat)
    (accept : Nat → Bool) (within : offset < field)
    (accepted : accept ((start + offset) % field) = true) :
    (scan field start accept).isSome := by
  unfold scan
  apply List.find?_isSome.mpr
  refine ⟨(start + offset) % field, ?_, ?_⟩
  · exact List.mem_map.mpr ⟨offset, List.mem_range.mpr within, rfl⟩
  · exact accepted

private abbrev field : Nat := 233970423115425145524320034830162017933

theorem published_seed_suffices (accept : Nat → Bool)
    (seedAccepted : accept 6 = true) :
    (scan field 2 accept).isSome := by
  have within : 4 < field := by decide
  have input : (2 + 4) % field = 6 := by decide
  apply scan_isSome_of_witness field 2 4 accept within
  simpa only [input] using seedAccepted

theorem combined_seed_suffices (accept : Nat → Bool)
    (seedAccepted : accept 1000 = true) :
    (scan field 1000 accept).isSome := by
  have within : 0 < field := by decide
  have input : (1000 + 0) % field = 1000 := by decide
  apply scan_isSome_of_witness field 1000 0 accept within
  simpa only [input] using seedAccepted

end Cryptopals.TwistFiniteCoordinateSearch
