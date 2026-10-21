import Solution2_9

namespace Cryptopals.PaddingValidation
open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.PKCS7

def unpad (size : Nat) (data : List Byte) : Option (List Byte) :=
  if validSize size ∧ data.length % size = 0 then
    match data.getLast? with
    | none => none
    | some last =>
        let count := last.toNat
        if 0 < count ∧ count ≤ size ∧ count ≤ data.length ∧
            data.drop (data.length - count) = List.replicate count last
        then some (data.take (data.length - count)) else none
  else none

theorem unpad_pad (size : Nat) (data : List Byte) (valid : validSize size) :
    (pad size data).bind (unpad size) = some data := by
  have bounds := paddingCount_bounds size data.length valid.1
  have fits := paddingCount_fits_byte size data.length valid
  have byte : (BitVec.ofNat 8 (paddingCount size data.length)).toNat =
      paddingCount size data.length := by
    simp [BitVec.toNat_ofNat, Nat.mod_eq_of_lt fits]
  have last : (padded size data).getLast? =
      some (BitVec.ofNat 8 (paddingCount size data.length)) := by
    simp [padded, List.getLast?_replicate, Nat.ne_of_gt bounds.1]
  simp only [pad, ite_eq_left valid, Option.bind_some]
  simp only [unpad, valid, padded_aligned size data valid.1, and_self, ite_true, last]
  simp [byte, padded, bounds.1, bounds.2]

theorem rejects_empty (size : Nat) : unpad size [] = none := by
  simp [unpad]

theorem rejects_unaligned (size : Nat) (data : List Byte) (bad : data.length % size ≠ 0) :
    unpad size data = none := by simp [unpad, bad]

theorem accepted_suffix (size : Nat) (data result : List Byte)
    (accepted : unpad size data = some result) :
    ∃ count : Nat, 0 < count ∧ count ≤ size ∧ data.length % size = 0 ∧
      data = result ++ List.replicate count (BitVec.ofNat 8 count) := by
  unfold unpad at accepted
  split at accepted
  next guard =>
    cases last : data.getLast? with
    | none => simp [last] at accepted
    | some byte =>
        simp only [last] at accepted
        split at accepted
        next suffix =>
          have body := Option.some.inj accepted
          refine ⟨byte.toNat, suffix.1, suffix.2.1, guard.2, ?_⟩
          have encoded : BitVec.ofNat 8 byte.toNat = byte := by simp
          rw [encoded, ← body, ← suffix.2.2.2]
          exact (List.take_append_drop _ _).symm
        next invalid => contradiction
  next invalid => contradiction

theorem challenge15_valid :
    unpad 16 (ascii "ICE ICE BABY" ++ List.replicate 4 0x04) = some (ascii "ICE ICE BABY") := by decide

theorem challenge15_bad_count :
    unpad 16 (ascii "ICE ICE BABY" ++ List.replicate 4 0x05) = none := by decide

theorem challenge15_bad_suffix :
    unpad 16 (ascii "ICE ICE BABY" ++ [0x01, 0x02, 0x03, 0x04]) = none := by decide

def run : IO Unit := do
  match unpad 16 (ascii "ICE ICE BABY" ++ List.replicate 4 0x04) with
  | some answer => IO.println (encode answer)
  | none => throw (IO.userError "Padding model example failed")

end Cryptopals.PaddingValidation
