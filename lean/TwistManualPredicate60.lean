import TwistParameters60
import ProjectiveIntegerLadder
import IntegerCurveCoordinates
import ConcreteChallenge60HostPredicate

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 4096

namespace Cryptopals.TwistManualPredicate60
open TwistParameters60

def projected (count order input : Nat) : Nat :=
  ProjectiveIntegerLadder.ladder field 534 input (count / order) width

/-- Entirely integer arithmetic: manual quadratic character, fixed-width
projective scalar operations and explicit prime-divisor screens. -/
def accepted (count order : Nat) (factors : List Nat) (input : Nat) : Bool :=
  decide (input % field ≠ 0 ∧
    IntegerCurveCoordinates.accepts field 534 1 0 input = false ∧
    projected count order input ≠ 0 ∧
    ProjectiveIntegerLadder.ladder field 534 (projected count order input) order width = 0 ∧
    ∀ prime ∈ factors,
      ProjectiveIntegerLadder.ladder field 534 (projected count order input) (order / prime) width ≠ 0)

theorem ladder_zero (input : Int) (scalar : Nat) :
    ProjectiveIntegerLadder.ladder field 534 input scalar width = 0 ↔
      MontgomeryLadder.hostLadderX (534 : ConcreteCurve.F) (input : ConcreteCurve.F) scalar 128 = 0 := by
  rw [ProjectiveIntegerLadder.ladder_value]
  exact ZMod.val_eq_zero _

theorem input_zero (input : Nat) : input % field = 0 ↔ (input : ConcreteCurve.F) = 0 := by
  change input % field = 0 ↔ (input : ZMod field) = 0
  simpa only [ZMod.val_natCast] using (ZMod.val_eq_zero (input : ZMod field))

theorem root_rejected (input : Nat) :
    IntegerCurveCoordinates.accepts field 534 1 0 input = false ↔
      ¬∃ y : ConcreteCurve.F, y^2 = MontgomeryLadder.rhs (534 : ConcreteCurve.F) (input : ConcreteCurve.F) := by
  change IntegerCurveCoordinates.accepts field 534 1 0 input = false ↔
    ¬∃ y : ZMod field, y^2 = MontgomeryLadder.rhs (534 : ZMod field) (input : ZMod field)
  rw [IntegerCurveCoordinates.rejects_exact field (by decide +kernel)]
  norm_num [IntegerCurveCoordinates.polynomial, MontgomeryLadder.rhs]
  have identity : (input : ZMod field) * input * input + 534 * input * input + input =
      (input : ZMod field)^3 + 534 * (input : ZMod field)^2 + input := by ring
  rw [identity]

theorem projected_field (order input : Nat) :
    (projected 233970423115425145549737651362517029924 order input : ConcreteCurve.F) =
      MontgomeryLadder.hostLadderX (534 : ConcreteCurve.F) (input : ConcreteCurve.F)
        (233970423115425145549737651362517029924 / order) 128 := by
  exact ProjectiveIntegerLadder.ladder_field field 534 input _ _

theorem projected_zero (order input : Nat) :
    projected 233970423115425145549737651362517029924 order input = 0 ↔
      MontgomeryLadder.hostLadderX (534 : ConcreteCurve.F) (input : ConcreteCurve.F)
        (233970423115425145549737651362517029924 / order) 128 = 0 :=
  ladder_zero input _

/-- The older group/probe certificates can be used without replacing the
new manual predicate by a classical square-root decision procedure. -/
theorem accepted_eq (order : Nat) (factors : List Nat) (input : Nat) :
    accepted 233970423115425145549737651362517029924 order factors input =
      ConcreteChallenge60HostPredicate.accepted order factors input := by
  unfold accepted ConcreteChallenge60HostPredicate.accepted
  congr 1
  apply propext
  simp only [ne_eq, input_zero, root_rejected, projected_zero, ladder_zero, Int.cast_natCast,
    projected_field]

end Cryptopals.TwistManualPredicate60
