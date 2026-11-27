import GCM64FullMapRows
import GCM64OracleObservationJoin64

set_option autoImplicit false

/-! A visible output of the Python/C# 128-row map applied to a candidate
word is exactly the corresponding bit of the packed dependency equation.
This identifies the map-construction and row-application arithmetic before
the hosts' cache and controller state transitions are considered. -/
namespace Cryptopals.GCM64SourceMapDotJoin64

open GCMLengthExtension GCM64PackedDependency GCM64FullMapRows

theorem source_map_dot_bit (actual : GF128Bit.Word)
    (position : Fin 2176) (output : Fin 32) :
    decide (manualPackedDot 128
      (sourceBasis position ⟨output.val, by omega⟩).toNat actual.toNat = 1) =
      (candidateEquation output actual.toNat).testBit position.val := by
  have sourceRow : sourceBasis position ⟨output.val, by omega⟩ =
      BitVec.ofNat 128
        (mapRow output (variablePower position) (variableBit position)) := by
    exact sourceMapRow_first32 output (variablePower position)
      (variableBit position)
  have rowBound :
      mapRow output (variablePower position) (variableBit position) <
        2 ^ 128 := by
    exact packBooleanRow_lt_two_pow _
  have encoded : (sourceBasis position ⟨output.val, by omega⟩).toNat =
      mapRow output (variablePower position) (variableBit position) := by
    rw [sourceRow, BitVec.toNat_ofNat, Nat.mod_eq_of_lt rowBound]
  rw [encoded]
  have sourceBit := candidateEquation_testBit output actual.toNat
    (variablePower position) (variableBit position)
  rw [variableIndex_components] at sourceBit
  exact sourceBit.symm

end Cryptopals.GCM64SourceMapDotJoin64
