import GCM64OracleDeltaCache
import GCM64OptimizedPacked64

set_option autoImplicit false

/-! The 32 visible rows of the hosts' cached effect are the packed
dependency rows. This file identifies their zero test with the Boolean
observation used by the finite recovery proof, including an arbitrary
previous tweak and a cached XOR delta. The full 128-row construction and
host control-flow refinement remain separate obligations. -/
namespace Cryptopals.GCM64OracleObservationJoin64

open GCMLengthExtension GCM64PackedDependency GCM64PackedGrayWindow
open GCM64PackedBoolean64 GCM64OracleDeltaCache

def visibleRows (actual : GF128Bit.Word) : Fin 32 → Nat :=
  fun output => candidateEquation output actual.toNat

private theorem zmod_two_zero_of_not_one (value : ZMod 2)
    (notOne : value ≠ 1) : value = 0 := by
  fin_cases value
  · rfl
  · exact (notOne rfl).elim

theorem visible_zero_iff_packed (actual : GF128Bit.Word)
    (tweak : BitVec 2176) :
    packedRows (visibleRows actual) tweak = 0 ↔
      packedObservation actual tweak.toNat = true := by
  rw [packed_observation_iff]
  constructor
  · intro zero output
    have bit := congrArg (fun value : BitVec 32 =>
      value.getLsbD output.val) zero
    rw [packedRows_bit] at bit
    have rowZero : dotZ (visibleRows actual output) tweak = 0 := by
      apply zmod_two_zero_of_not_one
      intro one
      simp [one] at bit
    simpa only [visibleRows] using
      (manualPackedDot_eq_dotZ (visibleRows actual output) tweak).trans rowZero
  · intro zero
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro bit inside
    let output : Fin 32 := ⟨bit, inside⟩
    have rowZero : dotZ (visibleRows actual output) tweak = 0 :=
      (manualPackedDot_eq_dotZ (visibleRows actual output) tweak).symm.trans
        (zero output)
    change (packedRows (visibleRows actual) tweak).getLsbD output.val =
      (0 : BitVec 32).getLsbD output.val
    rw [packedRows_bit]
    simp [rowZero]

theorem cache_accepts_eq_packed (actual : GF128Bit.Word)
    (previous next : BitVec 2176) (stored deltaEffect : BitVec 32)
    (storedCorrect : stored = packedRows (visibleRows actual) previous)
    (deltaCorrect : deltaEffect =
      packedRows (visibleRows actual) (previous ^^^ next)) :
    decide ((stored ^^^ deltaEffect).toNat = 0) =
      packedObservation actual next.toNat := by
  rw [cached_effect_step (visibleRows actual) previous next stored deltaEffect
    storedCorrect deltaCorrect]
  apply Bool.eq_iff_iff.mpr
  have toNatZero (value : BitVec 32) : value.toNat = 0 ↔ value = 0 := by
    constructor
    · intro zero
      have encoded := congrArg (BitVec.ofNat 32) zero
      simpa [BitVec.ofNat_toNat, BitVec.setWidth_eq] using encoded
    · intro zero
      simp [zero]
  simpa only [decide_eq_true_eq] using
    ((toNatZero _).trans (visible_zero_iff_packed actual next))

theorem cache_accepts_exact (actual : GF128Bit.Word)
    (previous next : BitVec 2176) (stored deltaEffect : BitVec 32)
    (storedCorrect : stored = packedRows (visibleRows actual) previous)
    (deltaCorrect : deltaEffect =
      packedRows (visibleRows actual) (previous ^^^ next)) :
    decide ((stored ^^^ deltaEffect).toNat = 0) =
      GCM64OptimizedPacked64.sourceWordObservation actual next.toNat := by
  rw [cache_accepts_eq_packed actual previous next stored deltaEffect
    storedCorrect deltaCorrect]
  exact (GCM64OptimizedPacked64.source_word_observation_eq_packed
    actual next.toNat).symm

end Cryptopals.GCM64OracleObservationJoin64
