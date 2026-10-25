import P256AddCorrect

set_option autoImplicit false

/-! End-to-end group interpretation of the literal full-add schedule,
including all vector stores, in its actual finite/non-equal domain. -/
namespace Cryptopals.P256AddGroup

open P256PointAlgebra P256CarryLimb

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

def imported (input : Point Words) : SchoofProjective.Point F :=
  P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))

theorem exact_source_domain (a : F) (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right)) :
    SchoofProjective.affine (imported (F := F) (P256AddCorrect.wordResult left right)) =
      SchoofProjective.affine (SchoofProjective.addHost a (imported left) (imported right)) ↔
        P256AddGeometry.GroupDomain (imported (F := F) left) (imported right) := by
  change SchoofProjective.affine (P256DoubleGeometry.projective
    (P256DoubleField.decoded (P256RawPointOps.packed (P256AddCorrect.wordResult left right)))) = _ ↔ _
  rw [P256AddCorrect.literal_field_formula left right leftBound rightBound safe]
  exact P256AddGeometry.exact_group_domain a _ _ P256FieldPrimitives.two_nonzero

theorem complete_domain_group (a b : F) (left right : Point Words) (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (domain : P256AddGeometry.GroupDomain (imported (F := F) left) (imported right))
    (leftRep : JacobianGroupArithmetic.Represents a b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (imported right) Q) :
    ∃ output, P256AddCorrect.runWords left right = some output ∧
      JacobianGroupArithmetic.Represents a b (imported output) (P + Q) := by
  refine ⟨P256AddCorrect.wordResult left right, P256AddCorrect.words_return left right leftBound rightBound, ?_⟩
  change SchoofProjective.affine (imported (F := F) (P256AddCorrect.wordResult left right)) = _
  rw [(exact_source_domain a left right leftBound rightBound safe).2 domain]
  exact JacobianGroupArithmetic.add_group a b _ _ P Q P256FieldPrimitives.two_nonzero leftRep rightRep

theorem complete_source_group (a b : F) (left right : Point Words) (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (leftFinite : (imported (F := F) left).z ≠ 0) (rightFinite : (imported (F := F) right).z ≠ 0)
    (nonEqual : SchoofProjective.crossX (imported (F := F) left) (imported right) ≠ 0 ∨
      SchoofProjective.crossY (imported (F := F) left) (imported right) ≠ 0)
    (leftRep : JacobianGroupArithmetic.Represents a b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (imported right) Q) :
    ∃ output, P256AddCorrect.runWords left right = some output ∧
      JacobianGroupArithmetic.Represents a b (imported output) (P + Q) := by
  refine ⟨P256AddCorrect.wordResult left right, P256AddCorrect.words_return left right leftBound rightBound, ?_⟩
  change JacobianGroupArithmetic.Represents a b
    (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed (P256AddCorrect.wordResult left right)))) _
  rw [P256AddCorrect.literal_field_formula left right leftBound rightBound safe, JacobianGroupArithmetic.Represents]
  change SchoofProjective.affine (SchoofProjective.addDistinct (imported left) (imported right)) = AffinePointArithmetic.encode (P + Q)
  rw [P256AddGeometry.finite_host_agreement a _ _ leftFinite rightFinite nonEqual]
  exact JacobianGroupArithmetic.add_group a b _ _ P Q P256FieldPrimitives.two_nonzero leftRep rightRep

theorem checked_source_group (a b : F) (left right : Point Words) (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (checked : P256AddField.safeCheck (P256RawPointOps.packed left) (P256RawPointOps.packed right) = true)
    (leftFinite : (imported (F := F) left).z ≠ 0) (rightFinite : (imported (F := F) right).z ≠ 0)
    (nonEqual : SchoofProjective.crossX (imported (F := F) left) (imported right) ≠ 0 ∨
      SchoofProjective.crossY (imported (F := F) left) (imported right) ≠ 0)
    (leftRep : JacobianGroupArithmetic.Represents a b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (imported right) Q) :
    ∃ output, P256AddCorrect.runWords left right = some output ∧
      JacobianGroupArithmetic.Represents a b (imported output) (P + Q) :=
  complete_source_group a b left right P Q leftBound rightBound ((P256AddField.safe_check_exact _ _).1 checked)
    leftFinite rightFinite nonEqual leftRep rightRep

theorem opposite_source_output (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (sameX : SchoofProjective.crossX (imported (F := F) left) (imported right) = 0) :
    ∃ output, P256AddCorrect.runWords left right = some output ∧ SchoofProjective.affine (imported (F := F) output) = none := by
  refine ⟨P256AddCorrect.wordResult left right, P256AddCorrect.words_return left right leftBound rightBound, ?_⟩
  unfold imported
  rw [P256AddCorrect.literal_field_formula left right leftBound rightBound safe]
  exact P256AddGeometry.cross_x_zero_output _ _ sameX

abbrev ConcreteField := ZMod P256CarryFault.prime

theorem concrete_domain_group (b : ConcreteField) (left right : Point Words)
    (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (domain : P256AddGeometry.GroupDomain (imported (F := ConcreteField) left) (imported right))
    (leftRep : JacobianGroupArithmetic.Represents (-3) b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents (-3) b (imported right) Q) :
    ∃ output, P256AddCorrect.runWords left right = some output ∧
      JacobianGroupArithmetic.Represents (-3) b (imported output) (P + Q) :=
  complete_domain_group (-3) b left right P Q leftBound rightBound safe domain leftRep rightRep

theorem concrete_source_group (b : ConcreteField) (left right : Point Words)
    (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (leftFinite : (imported (F := ConcreteField) left).z ≠ 0) (rightFinite : (imported (F := ConcreteField) right).z ≠ 0)
    (nonEqual : SchoofProjective.crossX (imported (F := ConcreteField) left) (imported right) ≠ 0 ∨
      SchoofProjective.crossY (imported (F := ConcreteField) left) (imported right) ≠ 0)
    (leftRep : JacobianGroupArithmetic.Represents (-3) b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents (-3) b (imported right) Q) :
    ∃ output, P256AddCorrect.runWords left right = some output ∧
      JacobianGroupArithmetic.Represents (-3) b (imported output) (P + Q) :=
  complete_source_group (-3) b left right P Q leftBound rightBound safe leftFinite rightFinite nonEqual leftRep rightRep

end Cryptopals.P256AddGroup
