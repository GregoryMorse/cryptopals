import P256SimdLane

set_option autoImplicit false

/-! Four independent 32-bit integer lanes. PADDL and PSUBL wrap each lane,
with no carry or borrow propagation to the adjacent lane. -/
namespace Cryptopals.P256SelectLane

open P256SimdLane

def encode (a b c d : Nat) : Nat := a + laneRadix * (b + laneRadix * (c + laneRadix * d))

def add (left right : Nat) : Nat :=
  encode ((lane left 0 + lane right 0) % laneRadix)
    ((lane left 1 + lane right 1) % laneRadix)
    ((lane left 2 + lane right 2) % laneRadix)
    ((lane left 3 + lane right 3) % laneRadix)

def sub (left right : Nat) : Nat :=
  encode ((lane left 0 + laneRadix - lane right 0) % laneRadix)
    ((lane left 1 + laneRadix - lane right 1) % laneRadix)
    ((lane left 2 + laneRadix - lane right 2) % laneRadix)
    ((lane left 3 + laneRadix - lane right 3) % laneRadix)

theorem encode_bound (a b c d : Nat) (ha : a < laneRadix) (hb : b < laneRadix)
    (hc : c < laneRadix) (hd : d < laneRadix) : encode a b c d < vectorRadix := by
  unfold encode vectorRadix laneRadix at *
  omega

theorem add_bound (left right : Nat) : add left right < vectorRadix :=
  encode_bound _ _ _ _ (Nat.mod_lt _ (by decide)) (Nat.mod_lt _ (by decide))
    (Nat.mod_lt _ (by decide)) (Nat.mod_lt _ (by decide))

theorem sub_bound (left right : Nat) : sub left right < vectorRadix :=
  encode_bound _ _ _ _ (Nat.mod_lt _ (by decide)) (Nat.mod_lt _ (by decide))
    (Nat.mod_lt _ (by decide)) (Nat.mod_lt _ (by decide))

theorem add_shuffled (left right : Nat) :
    add (shuffle0 left) (shuffle0 right) = shuffle0 (left + right) := by
  simp only [add, shuffle_lane left 0 (by decide), shuffle_lane left 1 (by decide),
    shuffle_lane left 2 (by decide), shuffle_lane left 3 (by decide),
    shuffle_lane right 0 (by decide), shuffle_lane right 1 (by decide),
    shuffle_lane right 2 (by decide), shuffle_lane right 3 (by decide), ← Nat.add_mod]
  rfl

theorem compare_shuffled (left right : Nat) :
    P256SimdLane.compare (shuffle0 left) (shuffle0 right) = if left % laneRadix = right % laneRadix then mask else 0 := by
  simp only [P256SimdLane.compare, shuffle_lane left 0 (by decide), shuffle_lane left 1 (by decide),
    shuffle_lane left 2 (by decide), shuffle_lane left 3 (by decide),
    shuffle_lane right 0 (by decide), shuffle_lane right 1 (by decide),
    shuffle_lane right 2 (by decide), shuffle_lane right 3 (by decide)]
  split_ifs <;> norm_num [mask, vectorRadix, laneRadix]

theorem sub_zero_mask : sub 0 mask = shuffle0 1 := by decide

theorem shuffle_mod (value : Nat) : shuffle0 (value % laneRadix) = shuffle0 value := by
  simp only [shuffle0, Nat.mod_mod]

theorem mask_select (value left right : Nat) (within : value < vectorRadix) :
    value &&& P256SimdLane.compare (shuffle0 left) (shuffle0 right) =
      if left % laneRadix = right % laneRadix then value else 0 := by
  rw [compare_shuffled]
  split_ifs <;> simp only [and_mask value within, Nat.and_zero]

end Cryptopals.P256SelectLane
