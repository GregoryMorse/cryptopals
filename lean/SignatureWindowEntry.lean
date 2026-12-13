import SignatureCubeConstruction
import RSAEntry

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 1024

namespace Cryptopals.SignatureWindowEntry
open FixedXor ModularArithmetic SignatureForgery IntegerNewtonRoot

theorem cube_successor_gap (root : Nat) : (root + 1)^3 ≤ root^3 + 3 * (root + 1)^2 := by
  have identity : (root + 1)^3 + (3 * root + 2) = root^3 + 3 * (root + 1)^2 := by ring
  omega

/-- A public size/slack condition derives the window; no successful root is supplied. -/
theorem ceiling_window (header scale bound : Nat) (fits : header * scale ≤ bound^3)
    (slack : 3 * bound^2 < scale) :
    PrefixWindow header scale ((ceiling (header * scale) 3)^3) := by
  have bounds := ceiling_bounds (header * scale) 3 (by decide)
  have small := (ceiling_le_iff (header * scale) 3 bound (by decide)).mpr fits
  refine ⟨bounds.1, ?_⟩
  by_cases zero : ceiling (header * scale) 3 = 0
  · rw [zero]
    have scalePositive : 0 < scale := by omega
    have productPositive := Nat.mul_pos (by omega : 0 < header + 1) scalePositive
    simpa using productPositive
  · have lower := bounds.2.resolve_left zero
    have pred : ceiling (header * scale) 3 - 1 + 1 = ceiling (header * scale) 3 := by omega
    have gap := cube_successor_gap (ceiling (header * scale) 3 - 1)
    rw [pred] at gap
    have square := Nat.pow_le_pow_left small 2
    nlinarith

def construct (header scale modulus : Nat) : Option Nat :=
  let root := ceiling (header * scale) 3
  if root < modulus ∧ header * scale ≤ root^3 % modulus ∧ root^3 % modulus < (header + 1) * scale
    then some root else none

theorem construct_complete (header scale modulus bound : Nat)
    (fits : header * scale ≤ bound^3) (slack : 3 * bound^2 < scale)
    (noWrap : (header + 1) * scale ≤ modulus) :
    construct header scale modulus = some (ceiling (header * scale) 3) := by
  have window := ceiling_window header scale bound fits slack
  have cubeInside : (ceiling (header * scale) 3)^3 < modulus := window.2.trans_le noWrap
  have rootSmall := (Nat.le_pow (a := ceiling (header * scale) 3) (by decide : 0 < 3)).trans_lt cubeInside
  unfold construct
  exact ite_eq_left ⟨rootSmall, by simpa only [Nat.mod_eq_of_lt cubeInside] using window.1,
    by simpa only [Nat.mod_eq_of_lt cubeInside] using window.2⟩

theorem returned_window (header scale modulus root : Nat) (found : construct header scale modulus = some root) :
    root < modulus ∧ PrefixWindow header scale (root^3 % modulus) := by
  unfold construct at found
  dsimp only at found
  split at found
  · rename_i guard
    have same := Option.some.inj found
    rw [← same]
    exact guard
  · contradiction

theorem strict_outside_rejected (header scale modulus root strict : Nat)
    (found : construct header scale modulus = some root)
    (outside : ¬PrefixWindow header scale strict) : root^3 % modulus ≠ strict := by
  intro same
  exact outside (same ▸ (returned_window header scale modulus root found).2)

theorem decode_append (left right : List Byte) :
    SRP.decodeInteger (left ++ right) = SRP.decodeInteger left * 256^right.length + SRP.decodeInteger right := by
  induction right using List.reverseRecOn with
  | nil => simp [SRP.decodeInteger]
  | append_singleton rest byte ih =>
    rw [← List.append_assoc, SRP.decodeInteger_append_digit, ih, SRP.decodeInteger_append_digit]
    simp only [List.length_append, List.length_singleton, pow_succ]
    ring

theorem decode_bound (data : List Byte) : SRP.decodeInteger data < 256^data.length := by
  induction data using List.reverseRecOn with
  | nil => decide
  | append_singleton rest byte ih =>
    rw [SRP.decodeInteger_append_digit]
    have digit : byte.toNat < 256 := byte.toFin.isLt
    simp only [List.length_append, List.length_singleton, pow_succ]
    nlinarith

theorem header_bound (tail : List Byte) (width : tail.length = 37) :
    SRP.decodeInteger ([0, 1] ++ tail) < 2^297 := by
  rw [decode_append]
  have smaller := decode_bound tail
  rw [width] at smaller ⊢
  have prefixValue : SRP.decodeInteger ([0, 1] : List Byte) = 1 := by decide
  rw [prefixValue]
  norm_num at smaller ⊢
  omega

/-- All 1024-bit prefix blocks of this shape have sufficient rounding room. -/
theorem complete_1024_prefix (tail : List Byte) (width : tail.length = 37)
    (modulus : Nat) (fullWidth : 2^1023 ≤ modulus) :
    construct (SRP.decodeInteger ([0, 1] ++ tail)) (2^712) modulus =
      some (ceiling (SRP.decodeInteger ([0, 1] ++ tail) * 2^712) 3) := by
  have headerSmall := header_bound tail width
  apply construct_complete _ _ _ (2^337)
  · nlinarith
  · norm_num
  · have scaled := Nat.mul_le_mul_right (2^712) (by omega : SRP.decodeInteger ([0, 1] ++ tail) + 1 ≤ 2^297)
    exact scaled.trans ((by norm_num : (2 : Nat)^297 * 2^712 ≤ 2^1023).trans fullWidth)

def Bad42 (header scale modulus : Nat) : Prop :=
  construct header scale modulus = none ∨
  ∃ root, construct header scale modulus = some root ∧
    ¬(root < modulus ∧ PrefixWindow header scale (root^3 % modulus))

theorem no_bad_42 (header scale modulus bound : Nat) (fits : header * scale ≤ bound^3)
    (slack : 3 * bound^2 < scale) (noWrap : (header + 1) * scale ≤ modulus) :
    ¬Bad42 header scale modulus := by
  rintro (none | ⟨root, found, wrong⟩)
  · rw [construct_complete header scale modulus bound fits slack noWrap] at none
    contradiction
  · exact wrong (returned_window header scale modulus root found)

end Cryptopals.SignatureWindowEntry
