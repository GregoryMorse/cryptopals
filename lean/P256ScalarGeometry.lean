import P256ScalarGroupPrimitives

set_option autoImplicit false

/-! A computable geometric domain from the actual full-add trace. Its
equivalence to the field condition uses the reached range checks. -/
namespace Cryptopals.P256ScalarGeometry

open P256PointAlgebra P256CarryFault P256ScalarGroupPrimitives P256FieldPrimitives

def Domain (left right : Point Nat) : Prop :=
  let trace := P256AddAlgebra.calculate P256RawPointOps.integers left right
  (left.z % prime = 0 ∧ right.z % prime = 0) ∨
    (left.z % prime ≠ 0 ∧ right.z % prime ≠ 0 ∧
      (trace.h % prime ≠ 0 ∨ trace.r % prime ≠ 0 ∨ left.y % prime = 0))

instance (left right : Point Nat) : Decidable (Domain left right) := by
  unfold Domain
  infer_instance

def domainCheck (left right : Point Nat) : Bool := decide (Domain left right)

theorem domain_check_exact (left right : Point Nat) : domainCheck left right = true ↔ Domain left right := by
  simp only [domainCheck, decide_eq_true_eq]

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

omit [DecidableEq F] [CharP F prime] in
theorem cross_x (left right : Point F) :
    (P256AddAlgebra.calculate P256DoubleField.field left right).h =
      SchoofProjective.crossX (P256DoubleGeometry.projective left) (P256DoubleGeometry.projective right) := by
  dsimp [P256AddAlgebra.calculate, P256DoubleField.field, SchoofProjective.crossX, P256DoubleGeometry.projective]
  ring

omit [DecidableEq F] [CharP F prime] in
theorem cross_y (left right : Point F) :
    (P256AddAlgebra.calculate P256DoubleField.field left right).r =
      SchoofProjective.crossY (P256DoubleGeometry.projective left) (P256DoubleGeometry.projective right) := by
  dsimp [P256AddAlgebra.calculate, P256DoubleField.field, SchoofProjective.crossY, P256DoubleGeometry.projective]
  ring

omit [DecidableEq F] in
theorem raw_h (left right : Point Nat) (leftBound : P256TableRaw.IntegerBound left)
    (rightBound : P256TableRaw.IntegerBound right) (safe : P256AddField.Safe left right) :
    (decode (P256AddAlgebra.calculate P256RawPointOps.integers left right).h : F) =
      SchoofProjective.crossX (imported left) (imported right) :=
  (P256AddField.complete_field_trace left right leftBound rightBound safe).h.trans (cross_x _ _)

omit [DecidableEq F] in
theorem raw_r (left right : Point Nat) (leftBound : P256TableRaw.IntegerBound left)
    (rightBound : P256TableRaw.IntegerBound right) (safe : P256AddField.Safe left right) :
    (decode (P256AddAlgebra.calculate P256RawPointOps.integers left right).r : F) =
      SchoofProjective.crossY (imported left) (imported right) :=
  (P256AddField.complete_field_trace left right leftBound rightBound safe).r.trans (cross_y _ _)

omit [DecidableEq F] in
theorem domain_exact (left right : Point Nat) (leftBound : P256TableRaw.IntegerBound left)
    (rightBound : P256TableRaw.IntegerBound right) (safe : P256AddField.Safe left right) :
    Domain left right ↔ P256AddGeometry.GroupDomain (imported (F := F) left) (imported right) := by
  have h := raw_h (F := F) left right leftBound rightBound safe
  have r := raw_r (F := F) left right leftBound rightBound safe
  simp only [Domain, P256AddGeometry.GroupDomain, ← h, ← r]
  change _ ↔
    ((decode left.z : F) = 0 ∧ (decode right.z : F) = 0) ∨
      ((decode left.z : F) ≠ 0 ∧ (decode right.z : F) ≠ 0 ∧
        ((decode _ : F) ≠ 0 ∨ (decode _ : F) ≠ 0 ∨ (decode left.y : F) = 0))
  simp only [ne_eq, decode_zero_iff]

theorem checked_add_group (b : F) (left right : Point Nat)
    (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (leftBound : P256TableRaw.IntegerBound left) (rightBound : P256TableRaw.IntegerBound right)
    (safe : P256AddField.Safe left right) (domain : Domain left right)
    (leftRep : Rep b left P) (rightRep : Rep b right Q) :
    Rep b (P256TableRaw.integers.add left right) (P + Q) :=
  add_group b left right P Q leftBound rightBound safe
    ((domain_exact left right leftBound rightBound safe).1 domain) leftRep rightRep

end Cryptopals.P256ScalarGeometry
