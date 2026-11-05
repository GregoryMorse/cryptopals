import SEAPointScanMeaning
import SEAGroupEntryWork

set_option autoImplicit false
set_option Elab.async false

/-! Once-only affine-instance preparation followed by the actual optional
point scan. Original signed coefficients are used for the scan polynomial;
canonical coefficients supply every later group-operation domain. -/
namespace Cryptopals.SEAPointPreparationEntry

structure Report where
  coefficients : SEAGroupEntryWork.Report
  scan : SEAPointScanProgram.Report
  work : Nat

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (budget : Nat) (verified : Bool) : Report :=
  let coefficients := SEAGroupEntryWork.compute csharp p a b
  let scanned := SEAPointScanProgram.compute csharp p a b budget verified
  ⟨coefficients, scanned, coefficients.work + scanned.work + 4⟩

def budget (csharp : Bool) (p : Nat) (a b : Int) (matchingBudget : Nat) : Nat :=
  SEAGroupEntryWork.budget p a b + SEAPointScanWork.budget csharp p a b matchingBudget + 4

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (matchingBudget : Nat) (verified : Bool) :
    (compute csharp p a b matchingBudget verified).work ≤ budget csharp p a b matchingBudget := by
  have coefficients := SEAGroupEntryWork.complete_cost csharp p a b (Fact.out : Nat.Prime p).pos
  have scan := SEAPointScanWork.complete_cost csharp p a b matchingBudget verified
  dsimp only [compute, budget]
  omega

theorem canonical_coefficients (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (matchingBudget : Nat) (verified : Bool) :
    (0 ≤ (compute csharp p a b matchingBudget verified).coefficients.a ∧ (compute csharp p a b matchingBudget verified).coefficients.a < p) ∧
      (0 ≤ (compute csharp p a b matchingBudget verified).coefficients.b ∧ (compute csharp p a b matchingBudget verified).coefficients.b < p) :=
  SEAGroupEntryWork.canonical csharp p a b (Fact.out : Nat.Prime p).pos

theorem accepted_generated_point (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    (matchingBudget : Nat) (verified : Bool) (point : SEAPointScanProgram.Coordinates)
    (member : point ∈ (compute csharp p a b matchingBudget verified).scan.points) :
    AffineCoordinateValidation.contains p (compute csharp p a b matchingBudget verified).coefficients.a
      (compute csharp p a b matchingBudget verified).coefficients.b (some point) = true := by
  obtain ⟨xRange, yRange, _, square⟩ := SEAPointScanMeaning.computed_valid csharp p large a b matchingBudget verified point member
  have fields := SEAGroupEntryWork.field_values csharp p a b
  rw [AffineCoordinateValidation.finite_guard, AffineCoordinateValidation.short_equation]
  exact ⟨xRange, yRange, by simpa only [compute, fields.1, fields.2] using square⟩

theorem generated_group_domain (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (matchingBudget : Nat) (verified : Bool) (point : SEAPointScanProgram.Coordinates)
    (member : point ∈ (compute csharp p a b matchingBudget verified).scan.points) :
    ∃ geometric : (AffinePointArithmetic.curve ((compute csharp p a b matchingBudget verified).coefficients.a : ZMod p)
        ((compute csharp p a b matchingBudget verified).coefficients.b : ZMod p)).Point,
      AffineCanonicalCoordinates.pointCoordinates p geometric = some point := by
  have smooth : (AffinePointArithmetic.curve ((compute csharp p a b matchingBudget verified).coefficients.a : ZMod p)
      ((compute csharp p a b matchingBudget verified).coefficients.b : ZMod p)).IsElliptic := by
    change (AffinePointArithmetic.curve ((SEAGroupEntryWork.compute csharp p a b).a : ZMod p)
      ((SEAGroupEntryWork.compute csharp p a b).b : ZMod p)).IsElliptic
    rw [SEAGroupEntryWork.same_curve]
    infer_instance
  exact (@AffineCoordinateValidation.contains_iff_point p _ _ _ smooth (some point)).mp
    (accepted_generated_point csharp p large a b matchingBudget verified point member)

theorem point_and_attempt_bounds (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (matchingBudget : Nat) (verified : Bool) :
    (compute csharp p a b matchingBudget verified).scan.points.length ≤ (compute csharp p a b matchingBudget verified).scan.attempts ∧
      (compute csharp p a b matchingBudget verified).scan.attempts ≤ min p p.size :=
  SEAPointScanWork.compute_counts csharp p a b matchingBudget verified

end Cryptopals.SEAPointPreparationEntry
