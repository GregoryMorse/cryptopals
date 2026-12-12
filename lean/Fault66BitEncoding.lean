import Fault66PostLeadingBits
import Fault66IndexedScan
import Solution8_66
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The 124 post-leading bits have one final bit after 123 recovered bits. -/
namespace Cryptopals.Fault66BitEncoding

open Cryptopals.FaultOracle
open Cryptopals.Fault66PostLeadingBits

private theorem expected_shift (actual : Nat → Bool) (count start : Nat) :
    expectedBits actual count (start + 1) =
      expectedBits (fun index => actual (index + 1)) count start := by
  induction count generalizing start with
  | zero => rfl
  | succ previous ih =>
      simp only [expectedBits]
      congr 1
      simpa only [Nat.add_assoc] using ih (start + 1)

theorem expected_bits_eq_take (bits : List Bool) (count : Nat)
    (within : count ≤ bits.length) :
    expectedBits (bitAt bits) count 0 = bits.take count := by
  induction count generalizing bits with
  | zero => rfl
  | succ previous ih =>
      cases bits with
      | nil => simp at within
      | cons first tail =>
          have tailWithin : previous ≤ tail.length := by
            simpa using within
          have shift :
              (fun index => bitAt (first :: tail) (index + 1)) =
                bitAt tail := by
            funext index
            simp [bitAt, List.drop_succ_cons]
          simp only [expectedBits, bitAt, List.drop_zero,
            List.headD_cons, List.take_succ_cons]
          rw [expected_shift, shift]
          exact congrArg (List.cons first) (ih tail tailWithin)

theorem full_width_encoding (bits : List Bool)
    (length : bits.length = 124) :
    coefficient 1 bits =
      2 * coefficient 1 (expectedBits (bitAt bits) 123 0) +
        (if bitAt bits 123 then 1 else 0) := by
  have prefixEq : expectedBits (bitAt bits) 123 0 =
      bits.take 123 := expected_bits_eq_take bits 123 (by omega)
  have dropLength : (bits.drop 123).length = 1 := by
    simp [length]
  cases tailEq : bits.drop 123 with
  | nil => simp [tailEq] at dropLength
  | cons last rest =>
      cases rest with
      | nil =>
          have split : bits = bits.take 123 ++ [last] := by
            have takeDrop := List.take_append_drop 123 bits
            simpa [tailEq] using takeDrop.symm
          have finalEq : bitAt bits 123 = last := by
            simp [bitAt, tailEq]
          calc
            coefficient 1 bits =
                coefficient 1 (bits.take 123 ++ [last]) :=
              congrArg (coefficient 1) split
            _ = 2 * coefficient 1 (bits.take 123) +
                  (if last then 1 else 0) := by
              simp [coefficient, List.foldl_append]
            _ = 2 * coefficient 1
                  (expectedBits (bitAt bits) 123 0) +
                  (if bitAt bits 123 then 1 else 0) := by
              rw [prefixEq, finalEq]
      | cons second remaining =>
          simp [tailEq] at dropLength

end Cryptopals.Fault66BitEncoding
