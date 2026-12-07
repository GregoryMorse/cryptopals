import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The 125-bit victim scalar has one fixed leading one and 124 remaining
bits. Every one of the 123 recoverable positions has a current bit and a
following bit in that same list. -/
namespace Cryptopals.Fault66PostLeadingBits

def bitAt (bits : List Bool) (index : Nat) : Bool :=
  (bits.drop index).headD false

theorem split_at_two (bits : List Bool) (stage : Nat)
    (available : stage + 2 ≤ bits.length) :
    bits = bits.take stage ++ bitAt bits stage ::
      bitAt bits (stage + 1) :: bits.drop (stage + 2) := by
  induction stage generalizing bits with
  | zero =>
      cases bits with
      | nil => simp at available
      | cons first tail =>
          cases tail with
          | nil => simp at available
          | cons second rest => simp [bitAt]
  | succ previous ih =>
      cases bits with
      | nil => simp at available
      | cons first tail =>
          have tailAvailable : previous + 2 ≤ tail.length := by
            simp at available
            omega
          have tailSplit := ih tail tailAvailable
          simpa [bitAt, List.take, List.drop, Nat.add_assoc]
            using congrArg (List.cons first) tailSplit

theorem full_width_stage_decomposition (bits : List Bool)
    (length : bits.length = 124) (stage : Nat)
    (stageBound : stage < 123) :
    bits = bits.take stage ++ bitAt bits stage ::
      bitAt bits (stage + 1) :: bits.drop (stage + 2) := by
  exact split_at_two bits stage (by omega)

end Cryptopals.Fault66PostLeadingBits
