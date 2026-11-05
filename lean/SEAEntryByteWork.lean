import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! The manual network-byte fold used by the bounded field-test sampler.
Every unreduced multiply/add is priced. The byte-provider runtime and its
distribution are external; no mathematical decode operation is a callback. -/
namespace Cryptopals.SEAEntryByteWork

open SchoofCrtStepWork

abbrev Byte := Fin 256

structure Report where
  value : Nat
  work : Nat

def next (acc : Nat) (byte : Byte) : Nat := 256 * acc + byte.val

def rowCost (acc : Nat) (byte : Byte) : Nat :=
  charge 256 acc + charge (256 * acc : Nat) byte.val + 5

def loop : List Byte → Nat → Report
  | [], acc => ⟨acc, 1⟩
  | byte :: rest, acc =>
      let later := loop rest (next acc byte)
      ⟨later.value, rowCost acc byte + later.work⟩

def compute (bytes : List Byte) : Report := loop bytes 0

def unitBudget (bits : Nat) : Nat := 2 * (2 * (bits + 9) + 1)^2 + 5

def budget (width : Nat) : Nat := width * unitBudget (8 * width) + 1

theorem next_bits (acc : Nat) (byte : Byte) :
    (next acc byte).size ≤ acc.size + 8 := by
  apply Nat.size_le.mpr
  have accBound := Nat.size_le.mp (Nat.le_refl acc.size)
  have byteBound := byte.isLt
  unfold next
  rw [pow_add]
  norm_num
  omega

theorem loop_value (bytes : List Byte) (acc : Nat) :
    (loop bytes acc).value = bytes.foldl (fun value byte => 256 * value + byte.val) acc := by
  induction bytes generalizing acc with
  | nil => rfl
  | cons byte rest ih => exact ih (next acc byte)

theorem manual_decode (bytes : List Byte) :
    (compute bytes).value = bytes.foldl (fun value byte => 256 * value + byte.val) 0 :=
  loop_value bytes 0

theorem loop_bits (bytes : List Byte) (acc : Nat) :
    (loop bytes acc).value.size ≤ acc.size + 8 * bytes.length := by
  induction bytes generalizing acc with
  | nil => simp [loop]
  | cons byte rest ih =>
      have later := ih (next acc byte)
      have first := next_bits acc byte
      change (loop rest (next acc byte)).value.size ≤ _
      simp only [List.length_cons]
      omega

theorem compute_bits (bytes : List Byte) :
    (compute bytes).value.size ≤ 8 * bytes.length := by
  simpa only [compute, Nat.size_zero, Nat.zero_add] using loop_bits bytes 0

theorem row_cost (acc bits : Nat) (byte : Byte) (within : acc.size ≤ bits) :
    rowCost acc byte ≤ unitBudget bits := by
  have product := product_bits 256 acc 9 bits (by decide) within
  have byteBits : byte.val.size ≤ 8 := Nat.size_le.mpr byte.isLt
  have first := charge_bound 256 acc (bits + 9)
    (by change 9 ≤ bits + 9; omega)
    (by simpa only [Int.natAbs_natCast] using (show acc.size ≤ bits + 9 by omega))
  have second := charge_bound (256 * acc : Nat) byte.val (bits + 9)
    (by simpa only [Int.natAbs_natCast] using (show (256 * acc).size ≤ bits + 9 by omega))
    (by simpa only [Int.natAbs_natCast] using (show byte.val.size ≤ bits + 9 by omega))
  unfold rowCost unitBudget
  omega

theorem loop_complete_cost (bytes : List Byte) (acc bits : Nat)
    (within : acc.size + 8 * bytes.length ≤ bits) :
    (loop bytes acc).work ≤ bytes.length * unitBudget bits + 1 := by
  induction bytes generalizing acc with
  | nil => simp [loop]
  | cons byte rest ih =>
      have first := row_cost acc bits byte (by simp only [List.length_cons] at within; omega)
      have bitStep := next_bits acc byte
      have later := ih (next acc byte) (by simp only [List.length_cons] at within; omega)
      change rowCost acc byte + (loop rest (next acc byte)).work ≤ _
      simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem complete_cost (bytes : List Byte) :
    (compute bytes).work ≤ budget bytes.length := by
  simpa only [compute, budget] using
    loop_complete_cost bytes 0 (8 * bytes.length) (by simp)

end Cryptopals.SEAEntryByteWork
