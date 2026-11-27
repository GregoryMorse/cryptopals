import GCM64SourceMapDotJoin64

set_option autoImplicit false

/-! The visible part of one cached host map applied to the secret word is
the packed dependency effect of the corresponding one-bit edit. This is the
base case for the aggregate XOR cache invariant. -/
namespace Cryptopals.GCM64HostEffectBasis64

open GCMLengthExtension GCM64PackedDependency GCM64PackedGrayWindow
open GCM64FullMapRows GCM64SourceMapDotJoin64
open GCM64OracleObservationJoin64
open GCM64SelectedEffect GCM64ShiftScan

def hostVisibleBasisEffect (actual : GF128Bit.Word)
    (position : Fin 2176) : BitVec 32 :=
  BitVec.ofNat 32 (packBooleanRow (fun output : Fin 32 =>
    decide (manualPackedDot 128
      (sourceBasis position ⟨output.val, by omega⟩).toNat actual.toNat = 1)))

private theorem onehot_bit (selected index : Fin 2176) :
    (((1 : BitVec 2176) <<< selected.val).getLsbD index.val) =
      decide (index = selected) := by
  simp only [BitVec.getLsbD_shiftLeft]
  by_cases same : index = selected
  · subst index
    simp
  · have different : index.val ≠ selected.val :=
      fun equal => same (Fin.ext equal)
    simp [same]
    omega

private theorem dotZ_onehot (row : Nat) (position : Fin 2176) :
    dotZ row ((1 : BitVec 2176) <<< position.val) =
      ((row.testBit position.val).toNat : ZMod 2) := by
  unfold dotZ
  simp_rw [onehot_bit position]
  have term :
      (fun x : Fin 2176 =>
        ((row.testBit x.val && decide (x = position)).toNat : ZMod 2)) =
      (fun x : Fin 2176 =>
        if x = position then ((row.testBit position.val).toNat : ZMod 2)
        else 0) := by
    funext x
    by_cases same : x = position
    · subst x
      simp
    · simp [same]
  rw [term]
  simp

theorem host_visible_basis_eq_packed (actual : GF128Bit.Word)
    (position : Fin 2176) :
    hostVisibleBasisEffect actual position =
      packedRows (visibleRows actual)
        ((1 : BitVec 2176) <<< position.val) := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro bit inside
  let output : Fin 32 := ⟨bit, inside⟩
  change (hostVisibleBasisEffect actual position).getLsbD output.val =
    (packedRows (visibleRows actual)
      ((1 : BitVec 2176) <<< position.val)).getLsbD output.val
  rw [hostVisibleBasisEffect, BitVec.getLsbD_ofNat,
    packBooleanRow_testBit, packedRows_bit, dotZ_onehot]
  rw [source_map_dot_bit actual position output]
  simp only [visibleRows]
  simp [output.isLt]
  have bool_cast (value : Bool) :
      value = decide (((value.toNat : Nat) : ZMod 2) = 1) := by
    cases value <;> decide
  exact bool_cast _

/-- The Python low-bit scan of the host's cached map effects equals the
packed effect for every selector, including zero and multi-bit deltas. -/
theorem python_delta_effect (actual : GF128Bit.Word)
    (selection : BitVec 2176) :
    xorSelectedLowbit (hostVisibleBasisEffect actual) selection =
      packedRows (visibleRows actual) selection := by
  have basis : hostVisibleBasisEffect actual =
      (fun index : Fin 2176 => packedRows (visibleRows actual)
        ((1 : BitVec 2176) <<< index.val)) := by
    funext index
    exact host_visible_basis_eq_packed actual index
  rw [basis]
  exact lowbit_effect_eq_packed (visibleRows actual) selection

/-- The C# right-shift scan computes the same aggregate cached effect. -/
theorem csharp_delta_effect (actual : GF128Bit.Word)
    (selection : BitVec 2176) :
    shiftScan (hostVisibleBasisEffect actual) selection
      (List.finRange 2176) =
      packedRows (visibleRows actual) selection := by
  have basis : hostVisibleBasisEffect actual =
      (fun index : Fin 2176 => packedRows (visibleRows actual)
        ((1 : BitVec 2176) <<< index.val)) := by
    funext index
    exact host_visible_basis_eq_packed actual index
  rw [basis]
  exact shiftScan_effect_eq_packed (visibleRows actual) selection

/-- Starting from a correct previous effect, the Python host-style XOR
update produces the correct next effect, regardless of jump length. -/
theorem python_cache_step (actual : GF128Bit.Word)
    (previous next : BitVec 2176) (stored : BitVec 32)
    (storedCorrect : stored = packedRows (visibleRows actual) previous) :
    stored ^^^ xorSelectedLowbit (hostVisibleBasisEffect actual)
      (previous ^^^ next) = packedRows (visibleRows actual) next := by
  apply GCM64OracleDeltaCache.cached_effect_step (visibleRows actual)
    previous next stored _ storedCorrect
  exact python_delta_effect actual (previous ^^^ next)

theorem csharp_cache_step (actual : GF128Bit.Word)
    (previous next : BitVec 2176) (stored : BitVec 32)
    (storedCorrect : stored = packedRows (visibleRows actual) previous) :
    stored ^^^ shiftScan (hostVisibleBasisEffect actual)
      (previous ^^^ next) (List.finRange 2176) =
        packedRows (visibleRows actual) next := by
  apply GCM64OracleDeltaCache.cached_effect_step (visibleRows actual)
    previous next stored _ storedCorrect
  exact csharp_delta_effect actual (previous ^^^ next)

theorem python_accepts_eq_packed (actual : GF128Bit.Word)
    (previous next : BitVec 2176) (stored : BitVec 32)
    (storedCorrect : stored = packedRows (visibleRows actual) previous) :
    decide ((stored ^^^ xorSelectedLowbit (hostVisibleBasisEffect actual)
      (previous ^^^ next)).toNat = 0) =
        GCM64PackedBoolean64.packedObservation actual next.toNat := by
  exact cache_accepts_eq_packed actual previous next stored _ storedCorrect
    (python_delta_effect actual (previous ^^^ next))

theorem csharp_accepts_eq_packed (actual : GF128Bit.Word)
    (previous next : BitVec 2176) (stored : BitVec 32)
    (storedCorrect : stored = packedRows (visibleRows actual) previous) :
    decide ((stored ^^^ shiftScan (hostVisibleBasisEffect actual)
      (previous ^^^ next) (List.finRange 2176)).toNat = 0) =
        GCM64PackedBoolean64.packedObservation actual next.toNat := by
  exact cache_accepts_eq_packed actual previous next stored _ storedCorrect
    (csharp_delta_effect actual (previous ^^^ next))

def pythonStep (actual : GF128Bit.Word)
    (state : BitVec 2176 × BitVec 32) (next : BitVec 2176) :
    BitVec 2176 × BitVec 32 :=
  (next, state.2 ^^^ xorSelectedLowbit (hostVisibleBasisEffect actual)
    (state.1 ^^^ next))

def csharpStep (actual : GF128Bit.Word)
    (state : BitVec 2176 × BitVec 32) (next : BitVec 2176) :
    BitVec 2176 × BitVec 32 :=
  (next, state.2 ^^^ shiftScan (hostVisibleBasisEffect actual)
    (state.1 ^^^ next) (List.finRange 2176))

/-- Every finite Python-style query sequence maintains the exact previous
effect, starting from the source's zero state. -/
theorem python_trace_invariant (actual : GF128Bit.Word)
    (queries : List (BitVec 2176)) :
    (queries.foldl (pythonStep actual) (0, 0)).2 =
      packedRows (visibleRows actual)
        (queries.foldl (pythonStep actual) (0, 0)).1 := by
  have maintain (items : List (BitVec 2176))
      (state : BitVec 2176 × BitVec 32)
      (correct : state.2 = packedRows (visibleRows actual) state.1) :
      (items.foldl (pythonStep actual) state).2 =
        packedRows (visibleRows actual)
          (items.foldl (pythonStep actual) state).1 := by
    induction items generalizing state with
    | nil => exact correct
    | cons next rest ih =>
        apply ih
        exact python_cache_step actual state.1 next state.2 correct
  exact maintain queries (0, 0) (GCM64PackedGrayWindow.packedRows_zero _).symm

theorem csharp_trace_invariant (actual : GF128Bit.Word)
    (queries : List (BitVec 2176)) :
    (queries.foldl (csharpStep actual) (0, 0)).2 =
      packedRows (visibleRows actual)
        (queries.foldl (csharpStep actual) (0, 0)).1 := by
  have maintain (items : List (BitVec 2176))
      (state : BitVec 2176 × BitVec 32)
      (correct : state.2 = packedRows (visibleRows actual) state.1) :
      (items.foldl (csharpStep actual) state).2 =
        packedRows (visibleRows actual)
          (items.foldl (csharpStep actual) state).1 := by
    induction items generalizing state with
    | nil => exact correct
    | cons next rest ih =>
        apply ih
        exact csharp_cache_step actual state.1 next state.2 correct
  exact maintain queries (0, 0) (GCM64PackedGrayWindow.packedRows_zero _).symm

end Cryptopals.GCM64HostEffectBasis64
