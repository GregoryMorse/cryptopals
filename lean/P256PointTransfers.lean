import P256PointCalls

set_option autoImplicit false

/-! Four-word bank transfers and independent stack-array indexing. Loads
and copies are the literal MOV schedules; stores preserve the word tuple.
No native address, pointer alias or calling-convention claim is made. -/
namespace Cryptopals.P256PointTransfers

open P256CarryLimb WordRegisterMachine
open P256PointSchedule (Bank)

def start : Bank → Nat
  | .left => 6
  | .right => 10

def write (state : State) (bank : Bank) (value : Words) : State :=
  put (put (put (put state (start bank) value.w0) (start bank + 1) value.w1)
    (start bank + 2) value.w2) (start bank + 3) value.w3

def loadCode (bank : Bank) (value : Words) : List Instruction :=
  [.mov (.imm value.w0) (start bank), .mov (.imm value.w1) (start bank + 1),
    .mov (.imm value.w2) (start bank + 2), .mov (.imm value.w3) (start bank + 3)]

def copyCode (source destination : Bank) : List Instruction :=
  [.mov (.reg (start source)) (start destination), .mov (.reg (start source + 1)) (start destination + 1),
    .mov (.reg (start source + 2)) (start destination + 2), .mov (.reg (start source + 3)) (start destination + 3)]

theorem load_exact (state : State) (bank : Bank) (value : Words) : run radix (loadCode bank value) state = write state bank value := rfl

theorem left_copy_exact (state : State) : run radix (copyCode .left .right) state =
    write state .right (P256PointCalls.view state .left) := rfl

theorem right_copy_exact (state : State) : run radix (copyCode .right .left) state =
    write state .left (P256PointCalls.view state .right) := rfl

theorem write_view (state : State) (bank : Bank) (value : Words) : P256PointCalls.view (write state bank value) bank = value := by
  cases bank <;> simp [write, start, P256PointCalls.view, WordRegisterViews.words4, put]

theorem other_bank_preserved (state : State) (value : Words) :
    P256PointCalls.view (write state .left value) .right = P256PointCalls.view state .right ∧
      P256PointCalls.view (write state .right value) .left = P256PointCalls.view state .left := by
  simp [write, start, P256PointCalls.view, WordRegisterViews.words4, put]

theorem carry_preserved (state : State) (bank : Bank) (value : Words) : (write state bank value).carry = state.carry := rfl

theorem write_bound (state : State) (bank : Bank) (value : Words)
    (within : WordRegisterBounds.Bounded radix state) (valueBound : bounded value) :
    WordRegisterBounds.Bounded radix (write state bank value) :=
  WordRegisterBounds.put_bound radix _ _ value.w3
    (WordRegisterBounds.put_bound radix _ _ value.w2
      (WordRegisterBounds.put_bound radix _ _ value.w1
        (WordRegisterBounds.put_bound radix state _ value.w0 within valueBound.1) valueBound.2.1) valueBound.2.2.1) valueBound.2.2.2

theorem load_checked (bank : Bank) (value : Words) (within : bounded value) :
    WordRegisterBounds.codeCheck radix (loadCode bank value) = true := by
  simp only [loadCode, WordRegisterBounds.codeCheck, List.all_cons, List.all_nil,
    WordRegisterBounds.instructionCheck, WordRegisterBounds.operandCheck, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨within.1, within.2.1, within.2.2.1, within.2.2.2⟩

theorem copy_checked (source destination : Bank) : WordRegisterBounds.codeCheck radix (copyCode source destination) = true := by rfl

theorem load_every_prefix (state : State) (bank : Bank) (value : Words) (count : Nat)
    (within : WordRegisterBounds.Bounded radix state) (valueBound : bounded value) :
    WordRegisterBounds.Bounded radix (run radix ((loadCode bank value).take count) state) :=
  WordRegisterBounds.prefix_bound radix state _ count (by decide) within (load_checked bank value valueBound)

theorem copy_every_prefix (state : State) (source destination : Bank) (count : Nat)
    (within : WordRegisterBounds.Bounded radix state) :
    WordRegisterBounds.Bounded radix (run radix ((copyCode source destination).take count) state) :=
  WordRegisterBounds.prefix_bound radix state _ count (by decide) within (copy_checked source destination)

def byteAddress (slot limb : Nat) : Nat := 32 * slot + 8 * limb

theorem frame_address_injective (leftSlot rightSlot leftLimb rightLimb : Nat)
    (leftBound : leftLimb < 4) (rightBound : rightLimb < 4)
    (same : byteAddress leftSlot leftLimb = byteAddress rightSlot rightLimb) : leftSlot = rightSlot ∧ leftLimb = rightLimb := by
  unfold byteAddress at same
  omega

theorem frame_other_slot (frame : Nat → Words) (slot other : Nat) (value : Words) (different : other ≠ slot) :
    Function.update frame slot value other = frame other := Function.update_of_ne different value frame

end Cryptopals.P256PointTransfers
