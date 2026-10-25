import P256ScalarGeometry
import P256TableRange
import P256TableComplete

set_option autoImplicit false

/-! The actual computed table's local mathematical domain. No order
assumption and no proposed output certificate are inputs to this check. -/
namespace Cryptopals.P256ScalarTableGroup

open P256PointAlgebra P256CarryFault P256ScalarGroupPrimitives

def geometryCheck (trace : P256TableAlgebra.Trace (Point Nat)) : Bool :=
  P256ScalarGeometry.domainCheck trace.p2 trace.p1 &&
  P256ScalarGeometry.domainCheck trace.p4 trace.p1 &&
  P256ScalarGeometry.domainCheck trace.p8 trace.p1 &&
  P256ScalarGeometry.domainCheck trace.p6 trace.p1 &&
  P256ScalarGeometry.domainCheck trace.p10 trace.p1 &&
  P256ScalarGeometry.domainCheck trace.p12 trace.p1 &&
  P256ScalarGeometry.domainCheck trace.p14 trace.p1

def tableCheck (input : Point Nat) : Bool :=
  let trace := P256TableAlgebra.calculate P256TableRaw.integers input
  P256TableRange.safeCheck trace && geometryCheck trace

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

theorem complete_group_trace (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound input) (checked : tableCheck input = true) (represents : Rep b input P) :
    P256TableAlgebra.TraceRel (Rep b)
      (P256TableAlgebra.calculate P256TableRaw.integers input) (P256TableGroup.multiples P) := by
  let t := P256TableAlgebra.calculate P256TableRaw.integers input
  simp only [tableCheck, Bool.and_eq_true] at checked
  have safe : P256TableRange.Safe t := (P256TableRange.safe_check_exact t).1 checked.1
  have geometry := checked.2
  simp only [geometryCheck, Bool.and_eq_true, P256ScalarGeometry.domain_check_exact, and_assoc] at geometry
  obtain ⟨g3, g5, g9, g7, g11, g13, g15⟩ := geometry
  have bounds := P256TableRaw.every_raw_value_bounded input within
  have p1 : Rep b t.p1 (1 • P) := by simpa only [t, P256TableAlgebra.calculate, one_nsmul] using represents
  have p2 : Rep b t.p2 (2 • P) := by
    have result := double_group b t.p1 (1 • P) bounds.p1.2 safe.p2 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p4 : Rep b t.p4 (4 • P) := by
    have result := double_group b t.p2 (2 • P) bounds.p2.2 safe.p4 p2
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p8 : Rep b t.p8 (8 • P) := by
    have result := double_group b t.p4 (4 • P) bounds.p4.2 safe.p8 p4
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p16 : Rep b t.p16 (16 • P) := by
    have result := double_group b t.p8 (8 • P) bounds.p8.2 safe.p16 p8
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p3 : Rep b t.p3 (3 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p2 t.p1 (2 • P) (1 • P)
      bounds.p2.2 bounds.p1.2 safe.p3 g3 p2 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p5 : Rep b t.p5 (5 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p4 t.p1 (4 • P) (1 • P)
      bounds.p4.2 bounds.p1.2 safe.p5 g5 p4 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p9 : Rep b t.p9 (9 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p8 t.p1 (8 • P) (1 • P)
      bounds.p8.2 bounds.p1.2 safe.p9 g9 p8 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p6 : Rep b t.p6 (6 • P) := by
    have result := double_group b t.p3 (3 • P) bounds.p3.2 safe.p6 p3
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p10 : Rep b t.p10 (10 • P) := by
    have result := double_group b t.p5 (5 • P) bounds.p5.2 safe.p10 p5
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p7 : Rep b t.p7 (7 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p6 t.p1 (6 • P) (1 • P)
      bounds.p6.2 bounds.p1.2 safe.p7 g7 p6 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p11 : Rep b t.p11 (11 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p10 t.p1 (10 • P) (1 • P)
      bounds.p10.2 bounds.p1.2 safe.p11 g11 p10 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p12 : Rep b t.p12 (12 • P) := by
    have result := double_group b t.p6 (6 • P) bounds.p6.2 safe.p12 p6
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p14 : Rep b t.p14 (14 • P) := by
    have result := double_group b t.p7 (7 • P) bounds.p7.2 safe.p14 p7
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p13 : Rep b t.p13 (13 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p12 t.p1 (12 • P) (1 • P)
      bounds.p12.2 bounds.p1.2 safe.p13 g13 p12 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  have p15 : Rep b t.p15 (15 • P) := by
    have result := P256ScalarGeometry.checked_add_group b t.p14 t.p1 (14 • P) (1 • P)
      bounds.p14.2 bounds.p1.2 safe.p15 g15 p14 p1
    simpa only [t, P256TableAlgebra.calculate, ← add_nsmul, Nat.reduceAdd] using result
  exact ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16⟩

theorem complete_group_table (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound input) (checked : tableCheck input = true) (represents : Rep b input P) :
    List.Forall₂ (Rep b) (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.integers input))
      (P256TableAlgebra.entries (P256TableGroup.multiples P)) :=
  P256TableAlgebra.entries_related _ _ _ (complete_group_trace b input P within checked represents)

end Cryptopals.P256ScalarTableGroup
