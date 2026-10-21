import RC4KSARepeatedKey
import RC4UniformBias
import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic.Abel

/-! Exact coordinates for a uniform 16-byte RC4 key: its first 16 KSA
swap indices. Each of these pivots is free, and the coordinate change is
a bijection. Subsequent KSA rounds reuse the same key bytes, so they must
be computed from this pivot history rather than sampled afresh. -/
namespace Cryptopals.RC4KSAPivotCoordinates

open RC4Core

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key
abbrev PivotHistory := Fin 16 → Byte

private theorem key_from_pivot (j state pivot : Byte) :
    j + state + (pivot - j - state) = pivot := by
  abel

private theorem pivot_from_key (j state key : Byte) :
    j + state + key - j - state = key := by
  abel

def pivotState (pivots : PivotHistory) : Nat → Byte × Equiv.Perm Byte
  | 0 => (0, Equiv.refl Byte)
  | rounds + 1 =>
      let previous := pivotState pivots rounds
      let i := Fin.ofNat 256 rounds
      let pivot := pivots (Fin.ofNat 16 rounds)
      (pivot, swapEntries previous.2 i pivot)

def encode (key : Key) : PivotHistory :=
  fun round => (keySchedule key (round.val + 1)).1

def decode (pivots : PivotHistory) : Key :=
  fun round =>
    let previous := pivotState pivots round.val
    pivots round - previous.1 - previous.2 (Fin.ofNat 256 round.val)

private theorem index_ofNat (round : Nat) (h : round < 16) :
    (Fin.ofNat 16 round) = ⟨round, h⟩ := by
  apply Fin.ext
  simp [Nat.mod_eq_of_lt h]

theorem pivotState_decode (pivots : PivotHistory) (round : Nat)
    (h : round ≤ 16) :
    keySchedule (decode pivots) round = pivotState pivots round := by
  induction round with
  | zero => rfl
  | succ round ih =>
      have hr : round < 16 := by omega
      have previous := ih (Nat.le_of_lt hr)
      simp only [keySchedule, pivotState]
      rw [previous]
      simp only [decode, index_ofNat round hr]
      cases state : pivotState pivots round with
      | mk j permutation =>
          rw [key_from_pivot]

theorem pivotState_encode (key : Key) (round : Nat)
    (h : round ≤ 16) :
    pivotState (encode key) round = keySchedule key round := by
  induction round with
  | zero => rfl
  | succ round ih =>
      have hr : round < 16 := by omega
      have previous := ih (Nat.le_of_lt hr)
      simp only [pivotState, keySchedule]
      rw [previous]
      simp only [encode, index_ofNat round hr]
      cases state : keySchedule key round with
      | mk j permutation =>
          simp only [state, keySchedule]
          rw [index_ofNat round hr]

theorem encode_decode (pivots : PivotHistory) :
    encode (decode pivots) = pivots := by
  funext round
  have h := pivotState_decode pivots (round.val + 1) (by omega : round.val + 1 ≤ 16)
  change (keySchedule (decode pivots) (round.val + 1)).1 = pivots round
  rw [h]
  simp only [pivotState, index_ofNat round.val round.isLt]

theorem decode_encode (key : Key) : decode (encode key) = key := by
  funext round
  have previous := pivotState_encode key round.val (by omega : round.val ≤ 16)
  simp only [decode, encode, previous]
  cases state : keySchedule key round.val with
  | mk j permutation =>
      simp only [keySchedule, state]
      rw [index_ofNat round.val round.isLt]
      exact pivot_from_key j (permutation (Fin.ofNat 256 round.val)) (key round)

def keyPivotEquiv : Key ≃ PivotHistory where
  toFun := encode
  invFun := decode
  left_inv := decode_encode
  right_inv := encode_decode

theorem pivot_history_card : Fintype.card PivotHistory = 2^128 := by
  rw [← Fintype.card_congr keyPivotEquiv]
  exact RC4UniformBias.keyspace_size

/-- Each prescribed 16-pivot history has exactly one 128-bit key. Thus a
uniform key makes the first 16 pivot indices jointly uniform, not merely
uniform one at a time. -/
theorem pivot_history_count_one (pivots : PivotHistory) :
    ((Finset.univ : Finset Key).filter fun key => encode key = pivots).card = 1 := by
  have singleton :
      ((Finset.univ : Finset Key).filter fun key => encode key = pivots) =
        {decode pivots} := by
    ext key
    simp only [Finset.mem_filter, Finset.mem_univ, true_and, Finset.mem_singleton]
    constructor
    · intro h
      calc
        key = decode (encode key) := (decode_encode key).symm
        _ = decode pivots := congrArg decode h
    · intro h
      rw [h]
      exact encode_decode pivots
  rw [singleton]
  simp

theorem pivot_history_probability (pivots : PivotHistory) :
    (((Finset.univ : Finset Key).filter fun key => encode key = pivots).card : ℚ) /
      (Fintype.card Key : ℚ) = 1 / (2 : ℚ)^128 := by
  rw [pivot_history_count_one, RC4UniformBias.keyspace_size]
  norm_num

/-- The exact z16/z32 population count can be computed equivalently by
enumerating all jointly uniform first-16 pivot histories and executing the
remaining KSA and PRGA with the deterministically reconstructed key. -/
theorem exact_key_count_in_pivot_coordinates (position : Nat) (value : Byte) :
    RC4UniformBias.keyCount position value =
      ((Finset.univ : Finset PivotHistory).filter fun pivots =>
        keyByte (decode pivots) position = value).card := by
  unfold RC4UniformBias.keyCount
  apply Finset.card_equiv keyPivotEquiv
  intro key
  simp only [Finset.mem_filter, Finset.mem_univ, true_and]
  change keyByte key position = value ↔
    keyByte (decode (encode key)) position = value
  rw [decode_encode]

theorem exact_key_weight_sum_in_pivot_coordinates (position : Nat)
    (weight : Byte → Int) :
    (∑ key : Key, weight (keyByte key position)) =
      ∑ pivots : PivotHistory, weight (keyByte (decode pivots) position) := by
  apply Fintype.sum_equiv keyPivotEquiv
  intro key
  change weight (keyByte key position) =
    weight (keyByte (decode (encode key)) position)
  rw [decode_encode]

end Cryptopals.RC4KSAPivotCoordinates
