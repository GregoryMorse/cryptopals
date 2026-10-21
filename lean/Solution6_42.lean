import IntegerRoots

set_option autoImplicit false

namespace Cryptopals.SignatureForgery
open Cryptopals.IntegerRoots

def PrefixAccepted (header block : List Nat) : Prop := ∃ suffix, block = header ++ suffix
def StrictAccepted (expected block : List Nat) : Prop := block = expected
def PrefixWindow (header scale value : Nat) : Prop := header * scale ≤ value ∧ value < (header + 1) * scale
def ceilCubeRoot (value : Nat) :=
  if (cubeRoot value)^3 = value then cubeRoot value else cubeRoot value + 1

theorem suffix_ignored (header suffix : List Nat) : PrefixAccepted header (header ++ suffix) :=
  ⟨suffix, rfl⟩

theorem strict_rejects_garbage (expected suffix : List Nat) (nonempty : suffix ≠ []) :
    ¬ StrictAccepted expected (expected ++ suffix) := by
  intro equal
  have length := congrArg List.length equal
  simp only [List.length_append] at length
  have empty : suffix.length = 0 := by omega
  exact nonempty (List.length_eq_zero_iff.mp empty)

theorem exact_block_accepted (expected : List Nat) : StrictAccepted expected expected := rfl

theorem ceiling_cube_above (value : Nat) : value ≤ (ceilCubeRoot value)^3 := by
  have bounds := cube_root_bounds value
  unfold ceilCubeRoot
  split
  · rename_i exact
    omega
  · omega

theorem cube_forgery_window (header scale modulus : Nat)
    (room : (ceilCubeRoot (header * scale))^3 < (header + 1) * scale)
    (noWrap : (header + 1) * scale ≤ modulus) :
    PrefixWindow header scale ((ceilCubeRoot (header * scale))^3 % modulus) := by
  have lower := ceiling_cube_above (header * scale)
  rw [Nat.mod_eq_of_lt (by omega)]
  exact ⟨lower, room⟩

theorem prefix_window_allows_suffix (header scale suffix : Nat) (inside : suffix < scale) :
    PrefixWindow header scale (header * scale + suffix) := by
  unfold PrefixWindow
  rw [Nat.add_mul]
  simp only [Nat.one_mul]
  omega

theorem rounded_cube_example :
    ceilCubeRoot 1000001 = 101 ∧ PrefixWindow 1 1000000 ((ceilCubeRoot 1000001)^3) := by
  unfold PrefixWindow
  decide +kernel

def run : IO Unit := IO.println s!"Signature prefix forgery model: ceiling cube root {ceilCubeRoot 1000001}"
end Cryptopals.SignatureForgery
