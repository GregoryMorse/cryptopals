import Solution2_15
import Solution1_8

namespace Cryptopals.ProfileAttack
open Cryptopals.FixedXor Cryptopals.SingleByteXor
abbrev Block := Cryptopals.AES128.State

def sanitize (email : List Byte) : List Byte :=
  email.filter fun byte => decide (byte ≠ 0x26 ∧ byte ≠ 0x3d)

theorem sanitized_no_metacharacters (email : List Byte) (byte : Byte)
    (member : byte ∈ sanitize email) : byte ≠ 0x26 ∧ byte ≠ 0x3d := by
  have filtered := List.mem_filter.mp member
  exact of_decide_eq_true filtered.2

def profileFor (email : List Byte) : List Byte :=
  ascii "email=" ++ sanitize email ++ ascii "&uid=10&role=user"

def profileBlocks (email : List Byte) : List Block :=
  Cryptopals.DetectECB.blocks16 (Cryptopals.PKCS7.padded 16 (profileFor email))

def baseEmail : List Byte := List.replicate 13 0x41
def stagedEmail : List Byte :=
  List.replicate 10 0x41 ++ Cryptopals.PKCS7.padded 16 (ascii "admin")

def encryptProfile (key : Block) (email : List Byte) : List Block :=
  Cryptopals.ECB.encrypt key (profileBlocks email)

-- The attacker sees only this encryption callback.
def forgeAdmin (query : List Byte → List Block) : List Block :=
  (query baseEmail).take 2 ++ ((query stagedEmail).drop 1).take 1

theorem forged_blocks_decrypt (key : Block) :
    Cryptopals.ECB.decrypt key (forgeAdmin (encryptProfile key)) =
      (profileBlocks baseEmail).take 2 ++ ((profileBlocks stagedEmail).drop 1).take 1 := by
  simp [forgeAdmin, encryptProfile, Cryptopals.ECB.encrypt, Cryptopals.ECB.decrypt,
    List.map_take, List.map_map, Function.comp_def,
    Cryptopals.AES128.decrypt_encrypt]

def adminProfile : List Byte :=
  ascii "email=" ++ baseEmail ++ ascii "&uid=10&role=admin"

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem chosen_profile_layout :
    ((profileBlocks baseEmail).take 2 ++ ((profileBlocks stagedEmail).drop 1).take 1).flatMap Vector.toList =
      Cryptopals.PKCS7.padded 16 adminProfile := by decide +kernel

theorem forge_admin_for_every_key (key : Block) :
    Cryptopals.PaddingValidation.unpad 16
      ((Cryptopals.ECB.decrypt key (forgeAdmin (encryptProfile key))).flatMap Vector.toList) =
        some adminProfile := by
  rw [forged_blocks_decrypt, chosen_profile_layout]
  have inverse := Cryptopals.PaddingValidation.unpad_pad 16 adminProfile (by decide)
  simpa [Cryptopals.PKCS7.pad, Cryptopals.PKCS7.validSize] using inverse

def run : IO Unit := do
  let key := Cryptopals.AES128.nistKey
  let plaintext := (Cryptopals.ECB.decrypt key (forgeAdmin (encryptProfile key))).flatMap Vector.toList
  match Cryptopals.PaddingValidation.unpad 16 plaintext with
  | some answer => IO.println (String.ofList (answer.map fun b => Char.ofNat b.toNat))
  | none => throw (IO.userError "Profile forgery model example failed")

end Cryptopals.ProfileAttack
