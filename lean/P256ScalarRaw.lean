import P256ScalarSource
import P256ScalarSelection
import P256StandaloneNegRaw
import P256MoveCorrect

set_option autoImplicit false

/-! All-raw scalar operations: literal table scan, correction-free sign,
complete point callees and both actual conditional copies. -/
namespace Cryptopals.P256ScalarRaw

open P256CarryLimb P256PointAlgebra

def signedWords (point : Point Words) (sign : Nat) : Point Words :=
  ⟨point.x, P256StandaloneNegRaw.negate point.y sign, point.z⟩

def signedIntegers (point : Point Nat) (sign : Nat) : Point Nat :=
  ⟨point.x, P256StandaloneNegRaw.value point.y sign, point.z⟩

def words (table : Nat → Nat) : P256ScalarAlgebra.Ops (Point Words) :=
  ⟨P256DoubleCorrect.wordResult, P256AddCorrect.wordResult,
    fun index => P256SelectComplete.result table index P256ScalarSelection.initial,
    signedWords, P256MoveCorrect.move⟩

def integers (table : List (Point Nat)) : P256ScalarAlgebra.Ops (Point Nat) :=
  ⟨P256TableRaw.integers.double, P256TableRaw.integers.add,
    P256ScalarSelection.rawSelect table, signedIntegers,
    fun left right condition => if condition % P256SimdLane.laneRadix = 0 then right else left⟩

theorem signed_bound (point : Point Words) (sign : Nat) (within : P256TableRaw.WordBound point) :
    P256TableRaw.WordBound (signedWords point sign) :=
  ⟨within.1, (P256StandaloneNegRaw.contract point.y sign within.2.1).1, within.2.2⟩

theorem signed_packing (point : Point Words) (sign : Nat) (within : P256TableRaw.WordBound point) :
    P256RawPointOps.packed (signedWords point sign) = signedIntegers (P256RawPointOps.packed point) sign :=
  point_ext _ _ rfl (P256StandaloneNegRaw.contract point.y sign within.2.1).2 rfl

theorem operations_related (input : Point Words) (within : P256TableRaw.WordBound input)
    (array : P256TableArray.State) (arrayBound : P256TableArrayBounds.Bounded array)
    (rows : ∀ slot (small : slot < 16), P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot =
      (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))[slot]'
        (by rw [P256TableAlgebra.entries_length]; exact small)) :
    P256ScalarAlgebra.OpRel P256TableRaw.Related (words (P256TableLayout.arrayView array.memory))
      (integers (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers (P256RawPointOps.packed input)))) := by
  constructor
  · exact P256TableRaw.primitive_relation.double
  · exact P256TableRaw.primitive_relation.add
  · exact P256ScalarSelection.lookup_related input within array arrayBound rows
  · intro a b sign related
    refine ⟨signed_bound a sign related.1, ?_⟩
    change P256RawPointOps.packed (signedWords a sign) = signedIntegers b sign
    rw [signed_packing a sign related.1, related.2]
  · intro a b c d condition left right
    refine ⟨P256MoveCorrect.move_bound a b condition left.1 right.1, ?_⟩
    change P256RawPointOps.packed (P256MoveCorrect.move a b condition) =
      if condition % P256SimdLane.laneRadix = 0 then d else c
    rw [P256MoveCorrect.move_exact a b condition left.1 right.1]
    split_ifs
    · exact right.2
    · exact left.2

theorem operations_closed (table : Nat → Nat) (tableBound : ∀ i, table i < radix) :
    P256ScalarAlgebra.OpRel (fun a b => a = b ∧ P256TableRaw.WordBound a) (words table) (words table) := by
  constructor
  · intro a b related
    exact ⟨congrArg P256DoubleCorrect.wordResult related.1, P256DoubleCorrect.output_bounded a related.2⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256AddCorrect.wordResult left.1 right.1, P256AddCorrect.output_bounded a b left.2 right.2⟩
  · intro index
    exact ⟨rfl, P256ScalarSelection.lookup_bound table tableBound index⟩
  · intro a b sign related
    exact ⟨congrArg (fun point => signedWords point sign) related.1, signed_bound a sign related.2⟩
  · intro a b c d condition left right
    exact ⟨congrArg₂ (fun a b => P256MoveCorrect.move a b condition) left.1 right.1,
      P256MoveCorrect.move_bound a b condition left.2 right.2⟩

theorem trace_bounds (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (point : Point Words)
    (within : P256TableRaw.WordBound point) (magnitude sign zeroFlag : Nat) :
    P256ScalarAlgebra.TraceRel (fun a b => a = b ∧ P256TableRaw.WordBound a)
      (P256ScalarAlgebra.calculate (words table) point magnitude sign zeroFlag)
      (P256ScalarAlgebra.calculate (words table) point magnitude sign zeroFlag) :=
  P256ScalarAlgebra.calculate_related _ _ _ (operations_closed table tableBound) point point ⟨rfl, within⟩ magnitude sign zeroFlag

theorem loop_bound (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (scalar : Words) (fuel : Nat)
    (cursor : P256ScalarSource.Cursor (Point Words)) (within : P256TableRaw.WordBound cursor.state.point) :
    P256TableRaw.WordBound (P256ScalarSource.loop (words table) scalar fuel cursor).state.point :=
  (P256ScalarSource.loop_related _ _ _ (operations_closed table tableBound) scalar fuel cursor cursor ⟨rfl, ⟨rfl, within⟩, rfl⟩).2.1.2

theorem complete_bound (table : Nat → Nat) (tableBound : ∀ i, table i < radix) (scalar : Words) :
    P256TableRaw.WordBound (P256ScalarSource.compute (words table) scalar).point :=
  (P256ScalarSource.complete_related _ _ _ (operations_closed table tableBound) scalar).1.2

theorem complete_related (input : Point Words) (within : P256TableRaw.WordBound input)
    (array : P256TableArray.State) (arrayBound : P256TableArrayBounds.Bounded array)
    (rows : ∀ slot (small : slot < 16), P256TableLayout.readPoint (P256TableLayout.arrayView array.memory) slot =
      (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))[slot]'
        (by rw [P256TableAlgebra.entries_length]; exact small)) (scalar : Words) :
    P256ScalarSource.Related P256TableRaw.Related
      (P256ScalarSource.compute (words (P256TableLayout.arrayView array.memory)) scalar)
      (P256ScalarSource.compute (integers (P256TableAlgebra.entries
        (P256TableAlgebra.calculate P256TableRaw.integers (P256RawPointOps.packed input)))) scalar) :=
  P256ScalarSource.complete_related _ _ _ (operations_related input within array arrayBound rows) scalar

def runWords (input : Point Words) (scalar : Words) : Option (Point Words) := do
  let array ← P256TableArray.run P256TableRaw.words P256TableProgram.program (P256TableArray.initial input)
  pure (P256ScalarSource.compute (words (P256TableLayout.arrayView array.memory)) scalar).point

def runIntegers (input : Point Nat) (scalar : Words) : Point Nat :=
  (P256ScalarSource.compute (integers (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers input))) scalar).point

theorem complete_source_return (input : Point Words) (scalar : Words) (within : P256TableRaw.WordBound input) :
    ∃ output, runWords input scalar = some output ∧ P256TableRaw.WordBound output ∧
      P256RawPointOps.packed output = runIntegers (P256RawPointOps.packed input) scalar := by
  obtain ⟨array, done, _, rows⟩ := P256TableArray.complete_array input
  have bounds := P256TableArrayBounds.run_bound _ _ array (P256TableArrayBounds.initial_bound input within) done
  have related := complete_related input within array bounds rows scalar
  refine ⟨_, ?_, related.1.1, related.1.2⟩
  simp [runWords, done]

end Cryptopals.P256ScalarRaw
