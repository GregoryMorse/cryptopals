import P256TableGroupStep

set_option autoImplicit false

/-! All sixteen actual raw table entries represent their exact group multiples. -/
namespace Cryptopals.P256TableGroup

open P256PointAlgebra P256CarryLimb

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

def multiples {G : Type*} [AddGroup G] (P : G) : P256TableAlgebra.Trace G :=
  ⟨1 • P, 2 • P, 3 • P, 4 • P, 5 • P, 6 • P, 7 • P, 8 • P, 9 • P, 10 • P, 11 • P, 12 • P, 13 • P, 14 • P, 15 • P, 16 • P⟩

theorem complete_group_trace (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P) :
    P256TableAlgebra.TraceRel (fun value point => JacobianGroupArithmetic.Represents (-3) b
      (P256AddGroup.imported (F := F) value) point)
      (P256TableAlgebra.calculate P256TableRaw.words input) (multiples P) := by
  let t := P256TableAlgebra.calculate P256TableRaw.words input
  have bounds := P256TableRaw.complete_raw_trace input within
  have p1 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p1) (1 • P) := by
    simpa only [t, P256TableAlgebra.calculate, one_nsmul] using represents
  have p2 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p2) (2 • P) :=
    P256TableGroupStep.double_multiple b t.p1 P 1 bounds.p1.1 safe.p2 p1
  have p4 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p4) (4 • P) :=
    P256TableGroupStep.double_multiple b t.p2 P 2 bounds.p2.1 safe.p4 p2
  have p8 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p8) (8 • P) :=
    P256TableGroupStep.double_multiple b t.p4 P 4 bounds.p4.1 safe.p8 p4
  have p16 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p16) (16 • P) :=
    P256TableGroupStep.double_multiple b t.p8 P 8 bounds.p8.1 safe.p16 p8
  have p3 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p3) (3 • P) :=
    P256TableGroupStep.add_multiple b t.p2 t.p1 P 2 (by decide) (by decide) order
      bounds.p2.1 bounds.p1.1 safe.p3 p2 p1
  have p5 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p5) (5 • P) :=
    P256TableGroupStep.add_multiple b t.p4 t.p1 P 4 (by decide) (by decide) order
      bounds.p4.1 bounds.p1.1 safe.p5 p4 p1
  have p9 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p9) (9 • P) :=
    P256TableGroupStep.add_multiple b t.p8 t.p1 P 8 (by decide) (by decide) order
      bounds.p8.1 bounds.p1.1 safe.p9 p8 p1
  have p6 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p6) (6 • P) :=
    P256TableGroupStep.double_multiple b t.p3 P 3 bounds.p3.1 safe.p6 p3
  have p10 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p10) (10 • P) :=
    P256TableGroupStep.double_multiple b t.p5 P 5 bounds.p5.1 safe.p10 p5
  have p7 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p7) (7 • P) :=
    P256TableGroupStep.add_multiple b t.p6 t.p1 P 6 (by decide) (by decide) order
      bounds.p6.1 bounds.p1.1 safe.p7 p6 p1
  have p11 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p11) (11 • P) :=
    P256TableGroupStep.add_multiple b t.p10 t.p1 P 10 (by decide) (by decide) order
      bounds.p10.1 bounds.p1.1 safe.p11 p10 p1
  have p12 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p12) (12 • P) :=
    P256TableGroupStep.double_multiple b t.p6 P 6 bounds.p6.1 safe.p12 p6
  have p14 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p14) (14 • P) :=
    P256TableGroupStep.double_multiple b t.p7 P 7 bounds.p7.1 safe.p14 p7
  have p13 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p13) (13 • P) :=
    P256TableGroupStep.add_multiple b t.p12 t.p1 P 12 (by decide) (by decide) order
      bounds.p12.1 bounds.p1.1 safe.p13 p12 p1
  have p15 : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported t.p15) (15 • P) :=
    P256TableGroupStep.add_multiple b t.p14 t.p1 P 14 (by decide) (by decide) order
      bounds.p14.1 bounds.p1.1 safe.p15 p14 p1
  exact ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16⟩

theorem complete_group_table (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P) :
    List.Forall₂ (fun value point => JacobianGroupArithmetic.Represents (-3) b
      (P256AddGroup.imported (F := F) value) point)
      (P256TableAlgebra.entries (P256TableAlgebra.calculate P256TableRaw.words input))
      (P256TableAlgebra.entries (multiples P)) :=
  P256TableAlgebra.entries_related _ _ _ (complete_group_trace b input P within order safe represents)

theorem complete_source_group (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input) (order : P256TableGroupStep.GoodOrder P)
    (safe : P256TableRange.Safe (P256TableRaw.packedTrace (P256TableAlgebra.calculate P256TableRaw.words input)))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) P) :
    ∃ table, P256TableSource.build P256TableRaw.words input = some table ∧
      List.Forall₂ (fun value point => JacobianGroupArithmetic.Represents (-3) b
        (P256AddGroup.imported (F := F) value) point) table (P256TableAlgebra.entries (multiples P)) :=
  ⟨_, P256TableSource.complete_table P256TableRaw.words input,
    complete_group_table b input P within order safe represents⟩

end Cryptopals.P256TableGroup
