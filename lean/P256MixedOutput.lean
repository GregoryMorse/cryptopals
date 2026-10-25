import P256MixedOutputProgram

set_option autoImplicit false

/-! Both literal SIMD selections and all six output MOVOU stores. The
second selection has priority: zero's low word equal to zero returns the
signed affine input even when selector's low word is also zero. -/
namespace Cryptopals.P256MixedOutput

open P256CarryLimb P256SimdMachine P256SimdLane P256PointAlgebra

def result (state : State) : Point Words := ⟨state.output 0, state.output 1, state.output 2⟩

def selected (one : Words) (selector zeroFlag : Nat) (frame : Nat → Words) : Point Words :=
  if zeroFlag % laneRadix = 0 then ⟨frame 3, frame 4, one⟩
  else if selector % laneRadix = 0 then ⟨frame 0, frame 1, frame 2⟩
  else ⟨frame 5, frame 6, frame 7⟩

set_option maxRecDepth 8192 in
set_option maxHeartbeats 1200000 in
theorem literal_output (state : State) (selector zeroFlag : Nat)
    (frameBound : ∀ slot, bounded (state.frame slot)) (oneBound : bounded P256MixedOutputProgram.one) :
    result (run P256MixedOutputProgram.one selector zeroFlag P256MixedOutputProgram.program state) =
      selected P256MixedOutputProgram.one selector zeroFlag state.frame := by
  have pairs : ∀ slot half, P256VectorCopy.pair (state.frame slot) half < vectorRadix :=
    fun slot half => word_vector_radix ▸ P256VectorCopy.pair_bounded _ (frameBound slot) half
  have onePairs : ∀ half, P256VectorCopy.pair P256MixedOutputProgram.one half < vectorRadix :=
    fun half => word_vector_radix ▸ P256VectorCopy.pair_bounded _ oneBound half
  have frameMasks : ∀ slot half, (P256VectorCopy.pair (state.frame slot) half) &&& mask =
      P256VectorCopy.pair (state.frame slot) half := fun slot half => and_mask _ (pairs slot half)
  have oneMasks : ∀ half, (P256VectorCopy.pair P256MixedOutputProgram.one half) &&& mask =
      P256VectorCopy.pair P256MixedOutputProgram.one half := fun half => and_mask _ (onePairs half)
  have frameCopies : ∀ old slot, P256VectorCopy.writePair
      (P256VectorCopy.writePair old 0 (P256VectorCopy.pair (state.frame slot) 0)) 1
      (P256VectorCopy.pair (state.frame slot) 1) = state.frame slot :=
    fun old slot => P256VectorCopy.both_halves old _ (frameBound slot)
  have oneCopies : ∀ old, P256VectorCopy.writePair
      (P256VectorCopy.writePair old 0 (P256VectorCopy.pair P256MixedOutputProgram.one 0)) 1
      (P256VectorCopy.pair P256MixedOutputProgram.one 1) = P256MixedOutputProgram.one :=
    fun old => P256VectorCopy.both_halves old _ oneBound
  by_cases selZero : selector % laneRadix = 0 <;> by_cases zeroZero : zeroFlag % laneRadix = 0
  all_goals simp [P256MixedOutputProgram.program, run, execute, flagValue, put, result, selected,
    compare_self, compare_shuffled_zero, selZero, zeroZero,
    frameMasks, oneMasks, frameCopies, oneCopies]

theorem one_bounded : bounded P256MixedOutputProgram.one := by norm_num [bounded, P256MixedOutputProgram.one, radix]

theorem one_packed : pack P256MixedOutputProgram.one = P256CarryFault.limbModulus % P256CarryFault.prime := by decide

theorem selection_priority (frame : Nat → Words) (selector zeroFlag : Nat) (zeroLow : zeroFlag % laneRadix = 0) :
    selected P256MixedOutputProgram.one selector zeroFlag frame = ⟨frame 3, frame 4, P256MixedOutputProgram.one⟩ := by
  simp only [selected, zeroLow, ↓reduceIte]

theorem selection_low_words (frame : Nat → Words) (selector zeroFlag : Nat) :
    selected P256MixedOutputProgram.one (selector % laneRadix) (zeroFlag % laneRadix) frame =
      selected P256MixedOutputProgram.one selector zeroFlag frame := by simp only [selected, Nat.mod_mod]

end Cryptopals.P256MixedOutput
