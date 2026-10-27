import SchoofTwoResidueWork
import SchoofCurveGuardWork

set_option autoImplicit false

/-! Post-primality curve checks through the complete computed two-torsion
residue. Accepted guards construct their own ellipticity proof. Rejected
inputs retain their full guard work and never execute polynomial work.
The primality predicate itself is priced separately in the outer counter. -/
namespace Cryptopals.SchoofCheckedTwoWork

structure Report where
  result : Option SchoofTwoResidueWork.Report
  work : Nat

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : Report :=
  let guardWork := SchoofCurveGuardWork.cost p a b
  if SchoofCurveGuardWork.accepts p a b then
    let actual := SchoofTwoResidueWork.compute csharp p a b
    ⟨some actual, guardWork + actual.work + 1⟩
  else ⟨none, guardWork + 1⟩

def budget (inputHeight height : Nat) : Nat :=
  SchoofCurveGuardWork.budget inputHeight height + SchoofTwoResidueWork.budget inputHeight height + 1

theorem rejected_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (rejected : SchoofCurveGuardWork.accepts p a b = false) :
    compute csharp p a b = ⟨none, SchoofCurveGuardWork.cost p a b + 1⟩ := by
  simp only [compute, rejected, Bool.false_eq_true, ↓reduceIte]

theorem accepted_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (accepted : SchoofCurveGuardWork.accepts p a b = true) :
    compute csharp p a b = ⟨some (SchoofTwoResidueWork.compute csharp p a b),
      SchoofCurveGuardWork.cost p a b + (SchoofTwoResidueWork.compute csharp p a b).work + 1⟩ := by
  simp only [compute, accepted, ↓reduceIte]

theorem none_iff_rejected (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (compute csharp p a b).result = none ↔ SchoofCurveGuardWork.accepts p a b = false := by
  cases accepted : SchoofCurveGuardWork.accepts p a b
  · rw [rejected_exact csharp p a b accepted]
    simp
  · rw [accepted_exact csharp p a b accepted]
    simp

theorem complete_cost (csharp : Bool) (p inputHeight height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    (compute csharp p a b).work ≤ budget inputHeight height := by
  have guardBound := SchoofCurveGuardWork.cost_bound p inputHeight height within a b ha hb
  have polynomialBound := SchoofTwoResidueWork.complete_cost csharp p inputHeight height within a b ha hb
  cases accepted : SchoofCurveGuardWork.accepts p a b
  · rw [rejected_exact csharp p a b accepted]
    change SchoofCurveGuardWork.cost p a b + 1 ≤ _
    unfold budget
    omega
  · rw [accepted_exact csharp p a b accepted]
    change SchoofCurveGuardWork.cost p a b + (SchoofTwoResidueWork.compute csharp p a b).work + 1 ≤ _
    unfold budget
    omega

theorem accepted_residue (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (accepted : SchoofCurveGuardWork.accepts p a b = true) :
    (compute csharp p a b).result.map SchoofTwoResidueWork.Report.value =
      some ((((p : Int) + 1 - (Nat.card
        (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) % 2).toNat) := by
  let := SchoofCurveGuardWork.accepted_isElliptic p a b accepted
  have large := (SchoofCurveGuardWork.accepted_conditions p a b accepted).1
  rw [accepted_exact csharp p a b accepted]
  change some (SchoofTwoResidueWork.compute csharp p a b).value = _
  rw [SchoofTwoResidueWork.exact_residue csharp p (by omega) a b]

theorem accepted_correct_and_bounded (csharp : Bool) (p inputHeight height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight)
    (accepted : SchoofCurveGuardWork.accepts p a b = true) :
    (compute csharp p a b).result.map SchoofTwoResidueWork.Report.value =
      some ((((p : Int) + 1 - (Nat.card
        (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) % 2).toNat) ∧
      (compute csharp p a b).work ≤ budget inputHeight height :=
  ⟨accepted_residue csharp p a b accepted, complete_cost csharp p inputHeight height within a b ha hb⟩

theorem valid_curve_correct_and_bounded (csharp : Bool) (p inputHeight height : Nat) [Fact (Nat.Prime p)]
    (large : 5 ≤ p) (within : p < 2 ^ height) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    (compute csharp p a b).result.map SchoofTwoResidueWork.Report.value =
      some ((((p : Int) + 1 - (Nat.card
        (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) % 2).toNat) ∧
      (compute csharp p a b).work ≤ budget inputHeight height :=
  accepted_correct_and_bounded csharp p inputHeight height within a b ha hb
    (SchoofCurveGuardWork.elliptic_accepted p large a b)

end Cryptopals.SchoofCheckedTwoWork
