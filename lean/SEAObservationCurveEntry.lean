import SEAElkiesCheckedGuards
import SchoofFreshResidueCollection

set_option autoImplicit false

/-! Original-input curve guards and the resulting fresh manual Schoof domain.
The field-primality predicate belongs to the caller; its distribution/work is
not inferred from this arithmetic guard. This module proves the actual
field-size/discriminant guard and derives ellipticity on the prime-field domain. -/
namespace Cryptopals.SEAObservationCurveEntry

open SchoofCrtStepWork

def height (p : Nat) (a b : Int) : Nat := max p.size (max a.natAbs.size b.natAbs.size) + 4

theorem height_bounds (p : Nat) (a b : Int) :
    p.size ≤ height p a b ∧ a.natAbs.size ≤ height p a b ∧ b.natAbs.size ≤ height p a b := by
  unfold height
  omega

structure Report where
  accepted : Bool
  work : Nat

def compute (csharp : Bool) (p : Nat) (a b : Int) : Report :=
  if p < 5 then ⟨false, charge p 5 + 3⟩ else
    let checked := SEAElkiesCheckedGuards.curve csharp p a b
    ⟨checked.accepted, charge p 5 + checked.work + 5⟩

def budget (p : Nat) (a b : Int) : Nat :=
  (2 * (p.size + 3) + 1)^2 + SEAElkiesCheckedGuards.curveBudget p (height p a b) + 5

theorem accepted_iff (csharp : Bool) (p : Nat) (a b : Int) :
    (compute csharp p a b).accepted = true ↔
      5 ≤ p ∧ SchoofCurveGuardWork.discriminant a b % (p : Int) ≠ 0 := by
  by_cases small : p < 5
  · simp only [compute, small, ite_true, Bool.false_eq_true, false_iff]
    omega
  · simpa only [compute, small, ite_false, and_iff_right (by omega : 5 ≤ p)] using
      SEAElkiesCheckedGuards.curve_accepted_iff csharp p (by omega) a b

theorem complete_cost (csharp : Bool) (p : Nat) (a b : Int) :
    (compute csharp p a b).work ≤ budget p a b := by
  have input := height_bounds p a b
  have comparison := charge_bound (p : Int) 5 (p.size + 3)
    (by simp only [Int.natAbs_natCast]; omega) (by change 3 ≤ p.size + 3; omega)
  unfold compute
  split
  · dsimp only
    unfold budget
    omega
  · rename_i large
    have checked := SEAElkiesCheckedGuards.curve_cost csharp p (height p a b)
      (by omega) a b input.2.1 input.2.2
    dsimp only
    unfold budget
    omega

theorem host_acceptance_agreement (p : Nat) (a b : Int) :
    (compute false p a b).accepted = (compute true p a b).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff, accepted_iff]

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
variable (accepted : (compute csharp p a b).accepted = true)

def freshCurve : SchoofFreshResidueCollection.Curve p (height p a b) where
  csharp := csharp
  a := a
  b := b
  large := by have valid := (accepted_iff csharp p a b).mp accepted; omega
  within := Nat.size_le.mp (height_bounds p a b).1
  aBound := (height_bounds p a b).2.1
  bBound := (height_bounds p a b).2.2

theorem fresh_curve_isElliptic :
    (QuadraticTwistCount.shortCurve
      ((freshCurve csharp p a b accepted).a : ZMod p)
      ((freshCurve csharp p a b accepted).b : ZMod p)).IsElliptic := by
  have valid := (accepted_iff csharp p a b).mp accepted
  apply SchoofCurveGuardWork.accepted_isElliptic p a b
  simp only [SchoofCurveGuardWork.accepts, show ¬p < 5 by omega, ite_false,
    decide_eq_true_eq]
  exact valid.2

theorem fresh_parameters_original (step : SchoofPrimeResidue.Auxiliary p) :
    let args := SchoofFreshResidueCollection.parameters (freshCurve csharp p a b accepted) step
    args.csharp = csharp ∧ args.a = a ∧ args.b = b ∧ args.index = step.ell ∧
      3 < p ∧ p < 2^(height p a b) ∧ Nat.Prime args.index ∧ (args.index : ZMod p) ≠ 0 := by
  dsimp only
  exact ⟨rfl, rfl, rfl, rfl, (freshCurve csharp p a b accepted).large,
    (freshCurve csharp p a b accepted).within, step.prime, step.primeToField⟩

end Cryptopals.SEAObservationCurveEntry
