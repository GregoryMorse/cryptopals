import P256TableSource
import P256AddCorrect
import P256DoublePrefixes

set_option autoImplicit false

/-! Complete literal-word and integer table computations. The relation
carries coordinate bounds, so all fifteen reached point calls receive
bounded raw inputs without assuming canonicality or a successful trace. -/
namespace Cryptopals.P256TableRaw

open P256PointAlgebra P256CarryLimb

def PointBound {V : Type*} (P : V → Prop) (point : Point V) : Prop := P point.x ∧ P point.y ∧ P point.z
def WordBound (point : Point Words) : Prop := PointBound bounded point
def IntegerBound (point : Point Nat) : Prop := PointBound (fun n => n < P256CarryFault.limbModulus) point

def words : P256TableAlgebra.Ops (Point Words) := ⟨P256DoubleCorrect.wordResult, P256AddCorrect.wordResult⟩
def integers : P256TableAlgebra.Ops (Point Nat) :=
  ⟨fun p => result (calculate P256RawPointOps.integers p),
    fun a b => P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.integers a b)⟩

def Related (point : Point Words) (raw : Point Nat) : Prop := WordBound point ∧ P256RawPointOps.packed point = raw

def packedTrace (trace : P256TableAlgebra.Trace (Point Words)) : P256TableAlgebra.Trace (Point Nat) :=
  ⟨P256RawPointOps.packed trace.p1, P256RawPointOps.packed trace.p2,
    P256RawPointOps.packed trace.p3, P256RawPointOps.packed trace.p4,
    P256RawPointOps.packed trace.p5, P256RawPointOps.packed trace.p6,
    P256RawPointOps.packed trace.p7, P256RawPointOps.packed trace.p8,
    P256RawPointOps.packed trace.p9, P256RawPointOps.packed trace.p10,
    P256RawPointOps.packed trace.p11, P256RawPointOps.packed trace.p12,
    P256RawPointOps.packed trace.p13, P256RawPointOps.packed trace.p14,
    P256RawPointOps.packed trace.p15, P256RawPointOps.packed trace.p16⟩

theorem packed_trace_eq (left : P256TableAlgebra.Trace (Point Words)) (right : P256TableAlgebra.Trace (Point Nat))
    (related : P256TableAlgebra.TraceRel Related left right) : packedTrace left = right := by
  cases right
  simp only [packedTrace, P256TableAlgebra.Trace.mk.injEq]
  exact ⟨related.p1.2, related.p2.2, related.p3.2, related.p4.2, related.p5.2, related.p6.2,
    related.p7.2, related.p8.2, related.p9.2, related.p10.2, related.p11.2, related.p12.2,
    related.p13.2, related.p14.2, related.p15.2, related.p16.2⟩

theorem word_operations_closed :
    P256TableAlgebra.OpRel (fun a b => a = b ∧ WordBound a) words words := by
  constructor
  · intro a b related
    exact ⟨congrArg P256DoubleCorrect.wordResult related.1, P256DoubleCorrect.output_bounded a related.2⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256AddCorrect.wordResult left.1 right.1, P256AddCorrect.output_bounded a b left.2 right.2⟩

theorem primitive_relation : P256TableAlgebra.OpRel Related words integers := by
  constructor
  · intro a b related
    refine ⟨P256DoubleCorrect.output_bounded a related.1, ?_⟩
    exact (P256DoubleCorrect.exact_raw_output a related.1).trans (congrArg integers.double related.2)
  · intro a b c d left right
    refine ⟨P256AddCorrect.output_bounded a b left.1 right.1, ?_⟩
    exact (P256AddCorrect.exact_raw_output a b left.1 right.1).trans (congrArg₂ integers.add left.2 right.2)

theorem complete_raw_trace (input : Point Words) (within : WordBound input) :
    P256TableAlgebra.TraceRel Related (P256TableAlgebra.calculate words input)
      (P256TableAlgebra.calculate integers (P256RawPointOps.packed input)) :=
  P256TableAlgebra.calculate_related Related words integers primitive_relation input _ ⟨within, rfl⟩

theorem complete_raw_table (input : Point Words) (within : WordBound input) :
    List.Forall₂ Related (P256TableAlgebra.entries (P256TableAlgebra.calculate words input))
      (P256TableAlgebra.entries (P256TableAlgebra.calculate integers (P256RawPointOps.packed input))) :=
  P256TableAlgebra.entries_related Related _ _ (complete_raw_trace input within)

theorem packed_trace_exact (input : Point Words) (within : WordBound input) :
    packedTrace (P256TableAlgebra.calculate words input) =
      P256TableAlgebra.calculate integers (P256RawPointOps.packed input) :=
  packed_trace_eq _ _ (complete_raw_trace input within)

theorem double_integer_bound (input : Point Nat) (within : IntegerBound input) : IntegerBound (integers.double input) := by
  have reached := P256RawPointOps.every_raw_value_bounded input within
  exact ⟨reached.xout.2, reached.yout.2, reached.zout.2⟩

theorem add_integer_bound (left right : Point Nat) (leftBound : IntegerBound left) (rightBound : IntegerBound right) :
    IntegerBound (integers.add left right) := by
  have reached := P256AddRaw.every_raw_value_bounded left right leftBound rightBound
  exact ⟨reached.xout.2, reached.yout.2, reached.zout.2⟩

theorem integer_operations_closed :
    P256TableAlgebra.OpRel (fun a b => a = b ∧ IntegerBound a) integers integers := by
  constructor
  · intro a b related
    exact ⟨congrArg integers.double related.1, double_integer_bound a related.2⟩
  · intro a b c d left right
    exact ⟨congrArg₂ integers.add left.1 right.1, add_integer_bound a b left.2 right.2⟩

theorem every_raw_value_bounded (input : Point Nat) (within : IntegerBound input) :
    P256TableAlgebra.TraceRel (fun a b => a = b ∧ IntegerBound a)
      (P256TableAlgebra.calculate integers input) (P256TableAlgebra.calculate integers input) :=
  P256TableAlgebra.calculate_related _ integers integers integer_operations_closed input input ⟨rfl, within⟩

theorem every_word_prefix (input : Point Words) (within : WordBound input) (count : Nat) :
    ∃ state, P256TableMachine.run words (P256TableProgram.program.take count) (P256TableMachine.initial input) = some state ∧
      P256TableMachine.Bounded WordBound state :=
  P256TableSource.every_prefix WordBound words word_operations_closed input within count

theorem every_integer_prefix (input : Point Nat) (within : IntegerBound input) (count : Nat) :
    ∃ state, P256TableMachine.run integers (P256TableProgram.program.take count) (P256TableMachine.initial input) = some state ∧
      P256TableMachine.Bounded IntegerBound state :=
  P256TableSource.every_prefix IntegerBound integers integer_operations_closed input within count

end Cryptopals.P256TableRaw
