import FixedWidthRadixOrder63
import Mathlib.SetTheory.Cardinal.Finite

set_option autoImplicit false

/-! Exact big-endian representation of bounded unsigned values. Width zero
admits only zero. Positive widths preserve leading zero bytes. -/
namespace Cryptopals.FixedWidthUnsignedBytes

open FixedWidthRadixOrder63

def valid (width : Nat) (bytes : List Nat) : Bool :=
  (bytes.length == width) && bytes.all (fun byte => decide (byte < 256))

theorem valid_iff (width : Nat) (bytes : List Nat) :
    valid width bytes = true ↔ bytes.length = width ∧ ∀ byte ∈ bytes, byte < 256 := by
  simp [valid]

def encode (width value : Nat) : Option (List Nat) :=
  if value < 256 ^ width then some (digits 256 width value) else none

def decode (width : Nat) (bytes : List Nat) : Option Nat :=
  if valid width bytes then some (code 256 bytes) else none

theorem digits_of_code (base : Nat) (positive : 0 < base) (values : List Nat)
    (bounded : ∀ digit ∈ values, digit < base) :
    digits base values.length (code base values) = values := by
  induction values with
  | nil => rfl
  | cons digit rest ih =>
    have restBounded : ∀ digit ∈ rest, digit < base :=
      fun d member => bounded d (List.mem_cons_of_mem _ member)
    have tailSmall := code_bound base rest restBounded
    have radixPositive : 0 < base ^ rest.length := pow_pos positive _
    simp only [List.length_cons, digits, code]
    rw [Nat.mul_add_mod_of_lt tailSmall, ih restBounded]
    rw [Nat.add_comm (digit * base ^ rest.length), Nat.add_mul_div_right _ _ radixPositive,
      Nat.div_eq_of_lt tailSmall, Nat.zero_add]

theorem encode_none_iff (width value : Nat) : encode width value = none ↔ 256 ^ width ≤ value := by
  by_cases within : value < 256 ^ width
  · simp [encode, within, Nat.not_le_of_gt within]
  · simp [encode, within, Nat.le_of_not_gt within]

theorem decode_some_iff (width value : Nat) (bytes : List Nat) :
    decode width bytes = some value ↔
      bytes.length = width ∧ (∀ byte ∈ bytes, byte < 256) ∧ code 256 bytes = value := by
  by_cases shape : valid width bytes = true
  · obtain ⟨length, octets⟩ := (valid_iff width bytes).mp shape
    rw [decode, ite_eq_left shape, Option.some.injEq]
    exact ⟨fun numeric => ⟨length, octets, numeric⟩, fun result => result.2.2⟩
  · rw [decode, ite_eq_right shape]
    constructor
    · intro impossible
      cases impossible
    · rintro ⟨length, octets, _⟩
      exact (shape ((valid_iff width bytes).mpr ⟨length, octets⟩)).elim

theorem decode_none_iff (width : Nat) (bytes : List Nat) :
    decode width bytes = none ↔ ¬(bytes.length = width ∧ ∀ byte ∈ bytes, byte < 256) := by
  rw [← valid_iff]
  by_cases shape : valid width bytes = true <;> simp [decode, shape]

theorem decode_encoded (width value : Nat) (within : value < 256 ^ width) :
    (encode width value).bind (decode width) = some value := by
  rw [encode, ite_eq_left within]
  apply (decode_some_iff width value _).mpr
  exact ⟨digits_length _ _ _, digits_bound _ _ _ (by decide) within, digits_code _ _ _ (by decide) within⟩

theorem encode_decoded (width : Nat) (bytes : List Nat) (shape : valid width bytes = true) :
    (decode width bytes).bind (encode width) = some bytes := by
  obtain ⟨length, octets⟩ := (valid_iff width bytes).mp shape
  have within : code 256 bytes < 256 ^ width := length ▸ code_bound _ _ octets
  rw [decode, ite_eq_left shape, Option.bind_some, encode, ite_eq_left within]
  rw [← length, digits_of_code _ (by decide) bytes octets]

private theorem zero_bytes_code (width : Nat) : code 256 (List.replicate width 0) = 0 := by
  induction width with
  | zero => rfl
  | succ width ih => simp [List.replicate_succ, code, ih]

theorem encode_zero_extend (width extra value : Nat) (within : value < 256 ^ width) :
    encode (extra + width) value = some (List.replicate extra 0 ++ digits 256 width value) := by
  let padded := List.replicate extra 0 ++ digits 256 width value
  have length : padded.length = extra + width := by simp [padded, digits_length]
  have octets : ∀ byte ∈ padded, byte < 256 := by
    intro byte member
    rcases List.mem_append.mp member with zeros | digitsMember
    · have isZero := List.eq_of_mem_replicate zeros
      subst byte
      decide
    · exact digits_bound 256 width value (by decide) within byte digitsMember
  have encodedValue : code 256 padded = value := by
    simp [padded, code_append, zero_bytes_code, digits_code 256 width value (by decide) within]
  have fits : value < 256 ^ (extra + width) := by
    simpa only [encodedValue, length] using code_bound 256 padded octets
  rw [encode, ite_eq_left fits]
  apply congrArg some
  change digits 256 (extra + width) value = padded
  rw [← encodedValue, ← length, digits_of_code _ (by decide) padded octets]

abbrev Block (width : Nat) := {bytes : List Nat // bytes.length = width ∧ ∀ byte ∈ bytes, byte < 256}

def blockEquiv (width : Nat) : Block width ≃ Fin (256 ^ width) where
  toFun block := ⟨code 256 block.val, by
    simpa only [block.property.1] using code_bound 256 block.val block.property.2⟩
  invFun value := ⟨digits 256 width value.val, digits_length _ _ _, digits_bound _ _ _ (by decide) value.isLt⟩
  left_inv block := Subtype.ext (by
    change digits 256 width (code 256 block.val) = block.val
    exact (congrArg (fun length => digits 256 length (code 256 block.val)) block.property.1.symm).trans
      (digits_of_code _ (by decide) block.val block.property.2))
  right_inv value := Fin.ext (digits_code _ _ _ (by decide) value.isLt)

def canonicalBlockEquiv (width limit : Nat) (fits : limit ≤ 256 ^ width) :
    {block : Block width // code 256 block.val < limit} ≃ Fin limit where
  toFun block := ⟨code 256 block.val.val, block.property⟩
  invFun value :=
    let block := (blockEquiv width).symm ⟨value.val, value.isLt.trans_le fits⟩
    ⟨block, by
      change code 256 (digits 256 width value.val) < limit
      rw [digits_code 256 width value.val (by decide) (value.isLt.trans_le fits)]
      exact value.isLt⟩
  left_inv block := Subtype.ext ((blockEquiv width).left_inv block.val)
  right_inv value := Fin.ext (digits_code 256 width value.val (by decide) (value.isLt.trans_le fits))

theorem canonical_block_count (width limit : Nat) (fits : limit ≤ 256 ^ width) :
    Nat.card {block : Block width // code 256 block.val < limit} = limit := by
  rw [Nat.card_congr (canonicalBlockEquiv width limit fits), Nat.card_fin]

end Cryptopals.FixedWidthUnsignedBytes
