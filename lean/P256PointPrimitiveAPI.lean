import P256InlineCorrect
import P256HalfLimb
import P256NegLimb

set_option autoImplicit false

/-! Total bounded-word interfaces for later point composition. All five
primitive operations have exact raw values; canonicality is never inferred
from a later operation's preconditions. -/
namespace Cryptopals.P256PointPrimitiveAPI

open P256CarryLimb WordRegisterViews
open WordRegisterControl

def zeros : Words := ⟨0, 0, 0, 0⟩

def initial (left right : Words) : State := ⟨P256InternalMulCorrect.initial left right, false⟩

def subtract (left right : Words) : Words :=
  words4 (run radix P256SubProgram.program (initial left right)).core 6 7 8 9

def half (input : Words) : Words :=
  words4 (run radix P256HalfProgram.program (initial input zeros)).core 6 7 8 9

def signedInitial (input : Words) (sign : Nat) : State :=
  ⟨WordRegisterMachine.put (P256InternalMulCorrect.initial input zeros) 1 sign, false⟩

def negate (input : Words) (sign : Nat) : Words :=
  words4 (run radix P256NegProgram.program (signedInitial input sign)).core 2 3 4 5

theorem zeros_bounded : bounded zeros := by unfold bounded zeros; decide

theorem view_bounded (state : WordRegisterMachine.State) (a b c d : Nat)
    (within : WordRegisterBounds.Bounded radix state) : bounded (words4 state a b c d) :=
  ⟨within.1 a, within.1 b, within.1 c, within.1 d⟩

theorem initial_bounded (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    WordRegisterBounds.Bounded radix (initial left right).core :=
  P256InternalMulCorrect.initial_bound left right leftBound rightBound

theorem signed_input_views (input : Words) (sign : Nat) :
    words4 (signedInitial input sign).core 6 7 8 9 = input ∧
      (signedInitial input sign).core.registers 1 = sign := by
  simp [signedInitial, WordRegisterMachine.put, P256InternalMulCorrect.initial, words4]

theorem signed_initial_bounded (input : Words) (sign : Nat) (within : bounded input) (signBound : sign < radix) :
    WordRegisterBounds.Bounded radix (signedInitial input sign).core :=
  WordRegisterBounds.put_bound radix _ 1 sign (initial_bounded input zeros within zeros_bounded) signBound

theorem subtract_contract (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    bounded (subtract left right) ∧ pack (subtract left right) = P256RawSubtraction.rawValue (pack left) (pack right) := by
  have bound := P256SubLimb.every_prefix (initial left right) (initial_bounded left right leftBound rightBound) 19
  have full : P256SubProgram.program.take 19 = P256SubProgram.program := rfl
  rw [full] at bound
  exact ⟨view_bounded _ 6 7 8 9 bound, P256SubLimb.source_contract (initial left right) leftBound rightBound⟩

theorem half_contract (input : Words) (within : bounded input) :
    bounded (half input) ∧ pack (half input) = P256HalfWords.halfValue (pack input) :=
  P256HalfLimb.source_contract (initial input zeros) within

theorem negate_contract (input : Words) (sign : Nat) (within : bounded input) (signBound : sign < radix) :
    bounded (negate input sign) ∧ pack (negate input sign) = P256NegLimb.value (pack input) sign := by
  have bound := P256NegLimb.every_prefix (signedInitial input sign) (signed_initial_bounded input sign within signBound) 28
  have full : P256NegProgram.program.take 28 = P256NegProgram.program := rfl
  rw [full] at bound
  have law := P256NegLimb.source_contract (signedInitial input sign) ((signed_input_views input sign).1.symm ▸ within)
  rw [(signed_input_views input sign).1, (signed_input_views input sign).2] at law
  exact ⟨view_bounded _ 2 3 4 5 bound, law⟩

theorem half_residue (input : Words) (within : bounded input) :
    2 * pack (half input) % P256CarryFault.prime = pack input % P256CarryFault.prime := by
  rw [(half_contract input within).2]
  exact P256HalfWords.residue _

theorem half_canonical (input : Words) (within : bounded input) (canonical : pack input < P256CarryFault.prime) :
    pack (half input) < P256CarryFault.prime := by
  rw [(half_contract input within).2]
  exact P256HalfWords.canonical_output _ canonical

theorem subtract_residue_iff (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    pack (subtract left right) % P256CarryFault.prime = P256RawSubtraction.fieldDifference (pack left) (pack right) ↔
      pack right ≤ pack left + P256CarryFault.prime := by
  rw [(subtract_contract left right leftBound rightBound).2]
  exact P256RawSubtraction.residue_iff _ _ (P256InlineCorrect.pack_bounded _ leftBound) (P256InlineCorrect.pack_bounded _ rightBound)

end Cryptopals.P256PointPrimitiveAPI
