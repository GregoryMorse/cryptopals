import P256TableRange
import P256TableOrder
import JacobianRepresentedDomain
import P256AddGroup

set_option autoImplicit false

/-! Derive every full-add geometric premise from the actual represented
group multiples. The identity and all orders at least fifteen are included;
each call retains its separately computed raw range conditions. -/
namespace Cryptopals.P256TableGroupStep

open P256PointAlgebra P256CarryLimb P256TableRaw

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

def GoodOrder {G : Type*} [AddGroup G] (P : G) : Prop := P = 0 ∨ P256TableOrder.Wide P 14

omit [CharP F P256CarryFault.prime] in
theorem addition_domain (b : F) (left right : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (n : Nat)
    (lower : 2 ≤ n) (upper : n ≤ 14) (order : GoodOrder P)
    (leftRep : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported left) (n • P))
    (rightRep : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported right) P) :
    P256AddGeometry.GroupDomain (P256AddGroup.imported (F := F) left) (P256AddGroup.imported right) := by
  rcases order with zeroPoint | wide
  · refine Or.inl ⟨?_, ?_⟩
    · exact (JacobianRepresentedDomain.infinity_iff_zero (-3) b _ (n • P) leftRep).2 (by simp only [zeroPoint, nsmul_zero])
    · exact (JacobianRepresentedDomain.infinity_iff_zero (-3) b _ P rightRep).2 zeroPoint
  · have separated := P256TableOrder.nonzero_distinct_even P wide n lower upper
    exact JacobianRepresentedDomain.nonzero_distinct_domain (-3) b _ _ (n • P) P
      leftRep rightRep separated.1 separated.2.1 separated.2.2

theorem double_multiple (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (n : Nat)
    (within : WordBound input) (safe : P256DoubleField.Safe (P256RawPointOps.packed input))
    (represents : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported input) (n • P)) :
    JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported (P256TableRaw.words.double input)) ((n + n) • P) := by
  obtain ⟨output, returned, law⟩ := P256DoubleCorrect.complete_source_group b input (n • P) within safe represents
  rw [P256DoubleCorrect.words_return, Option.some.injEq] at returned
  subst output
  simpa only [P256TableRaw.words, P256AddGroup.imported, add_nsmul] using law

theorem add_multiple (b : F) (left right : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (n : Nat)
    (lower : 2 ≤ n) (upper : n ≤ 14) (order : GoodOrder P)
    (leftBound : WordBound left) (rightBound : WordBound right)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (leftRep : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported left) (n • P))
    (rightRep : JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported right) P) :
    JacobianGroupArithmetic.Represents (-3) b (P256AddGroup.imported (P256TableRaw.words.add left right)) ((n + 1) • P) := by
  have domain := addition_domain b left right P n lower upper order leftRep rightRep
  obtain ⟨output, returned, law⟩ := P256AddGroup.complete_domain_group (-3) b left right (n • P) P
    leftBound rightBound safe domain leftRep rightRep
  rw [P256AddCorrect.words_return left right leftBound rightBound, Option.some.injEq] at returned
  subst output
  simpa only [P256TableRaw.words, add_nsmul, one_nsmul] using law

end Cryptopals.P256TableGroupStep
