import Mathlib.Data.List.Range

set_option autoImplicit false

/-! The source's descending bit positions and its exact coordinate fold.
The result holds for any state type and step function. -/
namespace Cryptopals.JacobianScalarBits

def bits (scalar width : Nat) : List Nat :=
  (List.range width).reverse.map (fun index => scalar / 2 ^ index % 2)

def recursive {V : Type*} (step : V → Nat → V) : Nat → Nat → V → V
  | 0, _, point => point
  | count + 1, scalar, point => step (recursive step count (scalar / 2) point) (scalar % 2)

def source {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) : V :=
  (bits scalar width).foldl step point

theorem divided_bit (scalar index : Nat) :
    scalar / 2 ^ (index + 1) % 2 = (scalar / 2) / 2 ^ index % 2 := by
  simp only [Nat.div_div_eq_div_mul, Nat.pow_succ, Nat.mul_comm]

theorem bits_succ (scalar width : Nat) :
    bits scalar (width + 1) = bits (scalar / 2) width ++ [scalar % 2] := by
  simp only [bits, List.range_succ_eq_map, List.reverse_cons, ← List.map_reverse,
    List.map_append, List.map_map, List.map_cons, List.map_nil, Nat.pow_zero, Nat.div_one]
  simp only [Function.comp_def, divided_bit]

theorem bits_length (scalar width : Nat) : (bits scalar width).length = width := by
  simp only [bits, List.length_map, List.length_reverse, List.length_range]

theorem bits_bound (scalar width : Nat) : ∀ bit ∈ bits scalar width, bit < 2 := by
  intro bit member
  obtain ⟨index, _, same⟩ := List.mem_map.mp member
  exact same ▸ Nat.mod_lt _ (by decide)

theorem source_succ {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    source step scalar (width + 1) point = step (source step (scalar / 2) width point) (scalar % 2) := by
  simp only [source, bits_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]

theorem source_recursive {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    source step scalar width point = recursive step width scalar point := by
  induction width generalizing scalar with
  | zero => rfl
  | succ width ih => rw [source_succ, recursive, ih]

theorem bits_at (scalar width index : Nat) (within : index < width) :
    (bits scalar width)[index]'(by rw [bits_length]; exact within) = scalar / 2 ^ (width - 1 - index) % 2 := by
  simp only [bits, List.getElem_map, List.getElem_reverse, List.length_range, List.getElem_range]

end Cryptopals.JacobianScalarBits
