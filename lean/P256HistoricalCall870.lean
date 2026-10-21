import P256InlineDouble

set_option autoImplicit false

/-!
Concrete arithmetic certificate for the first field-changing fault in
Wycheproof CVE-2017-8932 case 330 under Go 1.8.1. The operands and runtime
call index come from the pinned GDB replay. Lean checks the arithmetic; the
replay script checks the source call order, y-coordinate transport, and the
actual Go register values.
-/

namespace Cryptopals.P256HistoricalCall870

open P256CarryFault P256InlineDouble

def left : Nat :=
  0x2244747278e9c89e49b3b4ab37f38b98f9d580f7a7c1ad9e5eece65613d67a3b
def right : Nat :=
  0x224474718ed86f68f0674c03072fedc6f8ab54df45e37efad27783809419ea3e
def vulnerableY : Nat :=
  0xffffffffea115936594c68a830c39dd2012a2c1961de2ea38c7562d57fbc8ffc
def patchedY : Nat :=
  0x00000000ea115935594c68a830c39dd2012a2c1861de2ea38c7562d57fbc8ffd
def vulnerableInline : Nat :=
  0x00000000d422b26bb298d15061873ba402545831c3bc5d4718eac5aaff791ff9
def patchedInline : Nat :=
  0x00000001d422b26ab298d15061873ba402545830c3bc5d4718eac5aaff791ffa

theorem left_canonical : left < prime := by decide
theorem right_canonical : right < prime := by decide
theorem call870_triggers : carryTrigger left right := by
  unfold carryTrigger
  constructor <;> decide
theorem call870_upper_half : gap ≤ 2 * reducedSub left right := by decide

theorem call870_vulnerable_y : assemblySub left right = vulnerableY := by
  rw [assembly_sub_eq_buggy left right left_canonical right_canonical]
  decide

theorem call870_patched_y : reducedSub left right = patchedY := by decide

theorem call870_vulnerable_inline :
    sourceInlineDouble vulnerableY = vulnerableInline := by
  rw [← call870_vulnerable_y]
  decide

theorem call870_patched_inline :
    sourceInlineDouble patchedY = patchedInline := by decide

theorem call870_changes_field_residue :
    vulnerableInline % prime ≠ patchedInline % prime := by
  have h := assembly_sub_then_sourceInlineDouble_wrong left right
    left_canonical right_canonical call870_triggers call870_upper_half
  rw [call870_vulnerable_y, call870_patched_y,
    call870_vulnerable_inline] at h
  have hpatched : (2 * patchedY) % prime = patchedInline := by decide
  rw [hpatched] at h
  exact h

end Cryptopals.P256HistoricalCall870
