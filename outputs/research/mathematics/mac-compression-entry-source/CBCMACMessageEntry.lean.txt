import CBCMACFull
import Solution2_9

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CBCMACMessageEntry
open CBC CBCMACForgery
abbrev Byte := BitVec 8

def bytes (blocks : List Block) : List Byte := blocks.flatMap Vector.toList

theorem bytes_append (left right : List Block) :
    bytes (left ++ right) = bytes left ++ bytes right := by
  simp [bytes]

theorem bytes_cons (first : Block) (rest : List Block) :
    bytes (first :: rest) = first.toList ++ bytes rest := by simp [bytes]

theorem bytes_length (blocks : List Block) : (bytes blocks).length = 16 * blocks.length := by
  induction blocks with
  | nil => simp [bytes]
  | cons first rest ih => simp [bytes_cons, ih, Nat.mul_add, Nat.add_comm]

theorem aligned_prefix_padding (leading tail : List Byte) (aligned : leading.length % 16 = 0) :
    PKCS7.padded 16 (leading ++ tail) = leading ++ PKCS7.padded 16 tail := by
  simp only [PKCS7.padded, List.length_append, PKCS7.paddingCount]
  rw [Nat.add_mod, aligned, Nat.zero_add, Nat.mod_mod]
  exact List.append_assoc _ _ _

theorem block_prefix_padding (leading : List Block) (tail : List Byte) :
    PKCS7.padded 16 (bytes leading ++ tail) = bytes leading ++ PKCS7.padded 16 tail := by
  apply aligned_prefix_padding
  simp [bytes_length]

theorem first_block_frame (first : Block) (tail : List Byte) (tailBlocks : List Block)
    (framed : bytes tailBlocks = PKCS7.padded 16 tail) :
    bytes (first :: tailBlocks) = PKCS7.padded 16 (first.toList ++ tail) := by
  rw [bytes_cons, framed, aligned_prefix_padding _ _ (by simp)]

/-- Both full byte messages use exactly the same final padding, for any tail. -/
theorem variable_iv_message (key iv original replacement : Block)
    (tail : List Byte) (tailBlocks : List Block)
    (framed : bytes tailBlocks = PKCS7.padded 16 tail) :
    bytes (replacement :: tailBlocks) = PKCS7.padded 16 (replacement.toList ++ tail) ∧
    aesMac key (xorBlock iv (xorBlock original replacement)) (replacement :: tailBlocks) =
      aesMac key iv (original :: tailBlocks) := by
  exact ⟨first_block_frame replacement tail tailBlocks framed,
    (variable_iv_full_forgery key original replacement iv tailBlocks).symm⟩

theorem replacement_changes_message (original replacement : Block) (tail : List Byte)
    (different : original ≠ replacement) : original.toList ++ tail ≠ replacement.toList ++ tail := by
  intro equal
  have lists : original.toList = replacement.toList := List.append_cancel_right equal
  apply different
  exact Vector.toList_inj.mp lists

/-- The victim's entire padded message is included as data before the bridge.
Padding is then applied once at the new end, matching the controlled tail. -/
theorem fixed_iv_message (key : Block) (victim : List Block) (first : Block)
    (tail : List Byte) (tailBlocks : List Block)
    (framed : bytes tailBlocks = PKCS7.padded 16 tail) :
    let bridge := xorBlock first (aesMac key zeroIV victim)
    let forged := victim ++ bridge :: tailBlocks
    bytes forged = PKCS7.padded 16 (bytes victim ++ bridge.toList ++ tail) ∧
      aesMac key zeroIV forged = aesMac key zeroIV (first :: tailBlocks) := by
  dsimp only
  constructor
  · rw [bytes_append, bytes_cons, framed]
    rw [List.append_assoc, block_prefix_padding, aligned_prefix_padding _ _ (by simp)]
  · exact fixed_zero_iv_forgery key (aesMac key zeroIV victim) first victim tailBlocks rfl

theorem extension_changes_length (victim : List Block) (first : Block) (tail : List Byte)
    (nonempty : 0 < victim.length) :
    first.toList.length + tail.length < (bytes victim ++ first.toList ++ tail).length := by
  simp only [List.length_append, Vector.length_toList, bytes_length]
  omega

/-- This is the general byte-framed chosen-leading equation used by row 50. -/
theorem chosen_prefix_message (key : Block) (leading : List Block) (original : Block)
    (tail : List Byte) (tailBlocks : List Block)
    (framed : bytes tailBlocks = PKCS7.padded 16 tail) :
    let bridge := xorBlock (aesMac key zeroIV leading) original
    let forged := leading ++ bridge :: tailBlocks
    bytes forged = PKCS7.padded 16 (bytes leading ++ bridge.toList ++ tail) ∧
      aesMac key zeroIV forged = aesMac key zeroIV (original :: tailBlocks) := by
  dsimp only
  constructor
  · rw [bytes_append, bytes_cons, framed]
    rw [List.append_assoc, block_prefix_padding, aligned_prefix_padding _ _ (by simp)]
  · exact chosen_prefix_collision key zeroIV (aesMac key zeroIV leading) original leading
      tailBlocks rfl (xor_zero_iv original)

def countedMac (key : Block) : Block → List Block → Block × Nat
  | iv, [] => (iv, 0)
  | iv, first :: rest =>
      let result := countedMac key (aesStep key iv first) rest
      (result.1, result.2 + 1)

theorem counted_mac_exact (key iv : Block) (blocks : List Block) :
    countedMac key iv blocks = (aesMac key iv blocks, blocks.length) := by
  induction blocks generalizing iv with
  | nil => rfl
  | cons first rest ih => simp [countedMac, ih, aesMac, foldMac]

theorem extension_verification_work (victim suffix : List Block) (bridge : Block) :
    (victim ++ bridge :: suffix).length = victim.length + 1 + suffix.length := by simp; omega

theorem no_bad_variable_iv (key iv original replacement : Block) (suffix : List Block) :
    ¬ (aesMac key (xorBlock iv (xorBlock original replacement)) (replacement :: suffix) ≠
      aesMac key iv (original :: suffix)) := by
  exact not_not_intro (variable_iv_full_forgery key original replacement iv suffix).symm

theorem no_bad_fixed_iv (key : Block) (victim : List Block) (first : Block) (suffix : List Block) :
    ¬ (aesMac key zeroIV (victim ++ xorBlock first (aesMac key zeroIV victim) :: suffix) ≠
      aesMac key zeroIV (first :: suffix)) := by
  exact not_not_intro (fixed_zero_iv_forgery key _ first victim suffix rfl)

theorem no_bad_chosen_prefix (key : Block) (leading : List Block) (original : Block)
    (tail : List Byte) (tailBlocks : List Block)
    (framed : bytes tailBlocks = PKCS7.padded 16 tail) :
    ¬ (¬ (bytes (leading ++ xorBlock (aesMac key zeroIV leading) original :: tailBlocks) =
        PKCS7.padded 16 (bytes leading ++ (xorBlock (aesMac key zeroIV leading) original).toList ++ tail) ∧
      aesMac key zeroIV (leading ++ xorBlock (aesMac key zeroIV leading) original :: tailBlocks) =
        aesMac key zeroIV (original :: tailBlocks))) := by
  exact not_not_intro (chosen_prefix_message key leading original tail tailBlocks framed)

theorem no_bad_message49 (key iv original replacement : Block) (victim : List Block)
    (tail : List Byte) (tailBlocks : List Block)
    (framed : bytes tailBlocks = PKCS7.padded 16 tail) :
    ¬ (¬ (bytes (replacement :: tailBlocks) = PKCS7.padded 16 (replacement.toList ++ tail) ∧
      aesMac key (xorBlock iv (xorBlock original replacement)) (replacement :: tailBlocks) =
        aesMac key iv (original :: tailBlocks)) ∨
      ¬ (bytes (victim ++ xorBlock replacement (aesMac key zeroIV victim) :: tailBlocks) =
        PKCS7.padded 16 (bytes victim ++ (xorBlock replacement (aesMac key zeroIV victim)).toList ++ tail) ∧
      aesMac key zeroIV (victim ++ xorBlock replacement (aesMac key zeroIV victim) :: tailBlocks) =
        aesMac key zeroIV (replacement :: tailBlocks))) := by
  intro bad
  rcases bad with left | right
  · exact left (variable_iv_message key iv original replacement tail tailBlocks framed)
  · exact right (fixed_iv_message key victim replacement tail tailBlocks framed)

end Cryptopals.CBCMACMessageEntry
