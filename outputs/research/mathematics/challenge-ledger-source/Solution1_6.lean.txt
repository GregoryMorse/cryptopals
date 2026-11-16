import Solution1_5

namespace Cryptopals.BreakRepeatingXor
open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.RepeatingXor

def byteDistance (a b : Byte) : Nat := (a ^^^ b).cpop.toNat

theorem xor_mask_preserves_difference (a b mask : Byte) :
    (a ^^^ mask) ^^^ (b ^^^ mask) = a ^^^ b := by
  calc
    (a ^^^ mask) ^^^ (b ^^^ mask) = (a ^^^ b) ^^^ (mask ^^^ mask) := by ac_rfl
    _ = a ^^^ b := by simp

theorem byteDistance_comm (a b : Byte) : byteDistance a b = byteDistance b a := by
  simp [byteDistance, BitVec.xor_comm]

theorem byteDistance_self (a : Byte) : byteDistance a a = 0 := by simp [byteDistance]

theorem byteDistance_bound (a b : Byte) : byteDistance a b ≤ 8 :=
  BitVec.toNat_cpop_le (a ^^^ b)

theorem byteDistance_mask (a b mask : Byte) :
    byteDistance (a ^^^ mask) (b ^^^ mask) = byteDistance a b := by
  simp [byteDistance, xor_mask_preserves_difference]

def distance (left right : List Byte) : Nat := (left.zipWith byteDistance right).sum

def hammingDistance (left right : List Byte) : Option Nat :=
  if left.length = right.length then some (distance left right) else none

theorem distance_comm (left right : List Byte) : distance left right = distance right left := by
  induction left generalizing right with
  | nil => cases right <;> rfl
  | cons a rest ih =>
      cases right with
      | nil => rfl
      | cons b tail =>
          change byteDistance a b + distance rest tail = byteDistance b a + distance tail rest
          rw [byteDistance_comm a b, ih tail]

theorem distance_self (data : List Byte) : distance data data = 0 := by
  induction data with
  | nil => rfl
  | cons byte rest ih =>
      change byteDistance byte byte + distance rest rest = 0
      rw [byteDistance_self, ih]

theorem distance_bound (left right : List Byte) :
    distance left right ≤ 8 * left.length := by
  induction left generalizing right with
  | nil => simp [distance]
  | cons a rest ih =>
      cases right with
      | nil => simp [distance]
      | cons b tail =>
          have head := byteDistance_bound a b
          have restBound := ih tail
          change byteDistance a b + distance rest tail ≤ 8 * (rest.length + 1)
          omega

theorem hammingDistance_rejects_unequal (left right : List Byte)
    (unequal : left.length ≠ right.length) : hammingDistance left right = none := by
  simp [hammingDistance, unequal]

theorem distance_mask (left right : List Byte) (mask : Byte) :
    distance (singleByteXor left mask) (singleByteXor right mask) = distance left right := by
  induction left generalizing right with
  | nil => cases right <;> rfl
  | cons a rest ih =>
      cases right with
      | nil => rfl
      | cons b tail =>
          change byteDistance (a ^^^ mask) (b ^^^ mask) +
            distance (singleByteXor rest mask) (singleByteXor tail mask) =
              byteDistance a b + distance rest tail
          rw [byteDistance_mask, ih]

theorem challenge6_distance :
    hammingDistance (ascii "this is a test") (ascii "wokka wokka!!!") = some 37 := by decide

-- A column is every k-th byte. Nonempty key length is encoded in its type.
def periodic (key : Fin (k + 1) → Byte) (position : Nat) : Byte :=
  key ⟨position % (k + 1), Nat.mod_lt _ (by omega)⟩

def encrypted (data : Nat → Byte) (key : Fin (k + 1) → Byte) (position : Nat) : Byte :=
  data position ^^^ periodic key position

def column (data : Nat → Byte) (index : Fin (k + 1)) (row : Nat) : Byte :=
  data (row * (k + 1) + index.val)

theorem transpose_xor (data : Nat → Byte) (key : Fin (k + 1) → Byte)
    (index : Fin (k + 1)) (row : Nat) :
    column (encrypted data key) index row = column data index row ^^^ key index := by
  unfold column encrypted periodic
  congr 1
  congr 1
  apply Fin.ext
  simp [Nat.add_mod, Nat.mod_eq_of_lt index.isLt]

def interleave (columns : Fin (k + 1) → Nat → Byte) (position : Nat) : Byte :=
  columns ⟨position % (k + 1), Nat.mod_lt _ (by omega)⟩ (position / (k + 1))

theorem transpose_interleave (data : Nat → Byte) (position : Nat) :
    interleave (k := k) (column data) position = data position := by
  unfold interleave column
  congr 1
  simpa [Nat.mul_comm] using Nat.div_add_mod position (k + 1)

def pairDistances : List (List Byte) → List Nat
  | [] => []
  | head :: rest => rest.map (distance head) ++ pairDistances rest

def normalizedDistance (keySize : Nat) (completeBlocks : List (List Byte)) : Rat :=
  let samples := pairDistances completeBlocks
  mkRat (Int.ofNat samples.sum) (samples.length * keySize)

theorem normalizedDistance_lt_iff_cross (bitsA bitsB denominatorA denominatorB : Nat)
    (ha : 0 < denominatorA) (hb : 0 < denominatorB) :
    mkRat (Int.ofNat bitsA) denominatorA <
        mkRat (Int.ofNat bitsB) denominatorB ↔
      bitsA * denominatorB < bitsB * denominatorA := by
  have haR : (0 : Rat) < (denominatorA : Rat) := by exact_mod_cast ha
  have hbR : (0 : Rat) < (denominatorB : Rat) := by exact_mod_cast hb
  rw [Rat.mkRat_eq_div, Rat.mkRat_eq_div]
  rw [← Rat.mul_lt_mul_right haR, ← Rat.mul_lt_mul_right hbR]
  simp only [Rat.div_mul_cancel (Rat.ne_of_gt haR)]
  rw [Rat.mul_assoc, Rat.mul_comm (denominatorA : Rat)
    (denominatorB : Rat), ← Rat.mul_assoc]
  rw [Rat.div_mul_cancel (Rat.ne_of_gt hbR)]
  norm_cast
  simp only [Int.ofNat_eq_natCast, ← Int.natCast_mul, Int.ofNat_lt]

theorem normalization_denominator_positive (keySize : Nat) (positive : 0 < keySize)
    (first second : List Byte) (rest : List (List Byte)) :
    0 < (pairDistances (first :: second :: rest)).length * keySize := by
  simp only [pairDistances, List.length_append, List.length_map, List.length_cons]
  exact Nat.mul_pos (by omega) positive

-- Optimality among the tried key-size candidates follows from the shared search
-- theorem. Finding the true size and identifying English remain statistical.
-- video:program-entry:start
def run : IO Unit := do
  match hammingDistance (ascii "this is a test") (ascii "wokka wokka!!!") with
  | some answer =>
      unless answer == 37 do
        throw (IO.userError "Challenge 6 Hamming-distance example failed")
      IO.println s!"Hamming distance: {answer}"
  | none => throw (IO.userError "Unequal Hamming-distance input lengths")
-- video:program-entry:end

end Cryptopals.BreakRepeatingXor
