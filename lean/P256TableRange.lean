import P256TableRaw

set_option autoImplicit false

/-! Exact computed range conditions at all fifteen reached point calls. -/
namespace Cryptopals.P256TableRange

structure Safe (trace : P256TableAlgebra.Trace (P256PointAlgebra.Point Nat)) : Prop where
  p2 : P256DoubleField.Safe trace.p1
  p4 : P256DoubleField.Safe trace.p2
  p8 : P256DoubleField.Safe trace.p4
  p16 : P256DoubleField.Safe trace.p8
  p3 : P256AddField.Safe trace.p2 trace.p1
  p5 : P256AddField.Safe trace.p4 trace.p1
  p9 : P256AddField.Safe trace.p8 trace.p1
  p6 : P256DoubleField.Safe trace.p3
  p10 : P256DoubleField.Safe trace.p5
  p7 : P256AddField.Safe trace.p6 trace.p1
  p11 : P256AddField.Safe trace.p10 trace.p1
  p12 : P256DoubleField.Safe trace.p6
  p14 : P256DoubleField.Safe trace.p7
  p13 : P256AddField.Safe trace.p12 trace.p1
  p15 : P256AddField.Safe trace.p14 trace.p1

def safeCheck (trace : P256TableAlgebra.Trace (P256PointAlgebra.Point Nat)) : Bool :=
  P256DoubleField.safeCheck trace.p1 &&
  P256DoubleField.safeCheck trace.p2 &&
  P256DoubleField.safeCheck trace.p4 &&
  P256DoubleField.safeCheck trace.p8 &&
  P256AddField.safeCheck trace.p2 trace.p1 &&
  P256AddField.safeCheck trace.p4 trace.p1 &&
  P256AddField.safeCheck trace.p8 trace.p1 &&
  P256DoubleField.safeCheck trace.p3 &&
  P256DoubleField.safeCheck trace.p5 &&
  P256AddField.safeCheck trace.p6 trace.p1 &&
  P256AddField.safeCheck trace.p10 trace.p1 &&
  P256DoubleField.safeCheck trace.p6 &&
  P256DoubleField.safeCheck trace.p7 &&
  P256AddField.safeCheck trace.p12 trace.p1 &&
  P256AddField.safeCheck trace.p14 trace.p1

theorem safe_check_exact (trace : P256TableAlgebra.Trace (P256PointAlgebra.Point Nat)) :
    safeCheck trace = true ↔ Safe trace := by
  simp only [safeCheck, Bool.and_eq_true, P256DoubleField.safe_check_exact, P256AddField.safe_check_exact, and_assoc]
  constructor
  · rintro ⟨h2, h4, h8, h16, h3, h5, h9, h6, h10, h7, h11, h12, h14, h13, h15⟩
    exact ⟨h2, h4, h8, h16, h3, h5, h9, h6, h10, h7, h11, h12, h14, h13, h15⟩
  · intro safe; exact ⟨safe.p2, safe.p4, safe.p8, safe.p16, safe.p3, safe.p5, safe.p9, safe.p6, safe.p10, safe.p7, safe.p11, safe.p12, safe.p14, safe.p13, safe.p15⟩

theorem word_integer_safe_iff (input : P256PointAlgebra.Point P256CarryLimb.Words)
    (within : P256TableRaw.WordBound input) :
    Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)) ↔
      Safe (P256TableAlgebra.calculate P256TableRaw.integers (P256RawPointOps.packed input)) := by
  rw [P256TableRaw.packed_trace_exact input within]

end Cryptopals.P256TableRange
