import SEAMatchingPreparationWork
import SEAPointPreparationEntry

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! A complete original-input point/table package. The point is decoded
from the actual bounded scan, not supplied as a favorable input. Empty or
exhausted scans remain paid fast deferrals for the later total controller.
R7 schedules this once-only entry and its possibly repeated table attempts. -/
namespace Cryptopals.SEAMatchingGeneratedEntry

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion

abbrev groupCurve (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :=
  curve ((SEAGroupEntryWork.compute csharp p a b).a : ZMod p) ((SEAGroupEntryWork.compute csharp p a b).b : ZMod p)

def decodedPoint (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (limit : Nat) (verified : Bool)
    (point : SEAPointScanProgram.Coordinates)
    (member : point ∈ (SEAPointPreparationEntry.compute csharp p a b limit verified).scan.points) :
    (groupCurve csharp p a b).Point := by
  letI : (groupCurve csharp p a b).IsElliptic := by
    dsimp only [groupCurve]
    rw [SEAGroupEntryWork.same_curve]
    infer_instance
  have accepted := SEAPointPreparationEntry.accepted_generated_point csharp p large a b limit verified point member
  have onCurve := (AffineCoordinateValidation.finite_guard p _ _ point.1 point.2).mp accepted
  exact .some (point.1 : ZMod p) (point.2 : ZMod p)
    ((groupCurve csharp p a b).equation_iff_nonsingular.mp onCurve.2.2)

theorem decoded_coordinates (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (limit : Nat) (verified : Bool)
    (point : SEAPointScanProgram.Coordinates)
    (member : point ∈ (SEAPointPreparationEntry.compute csharp p a b limit verified).scan.points) :
    AffineCanonicalCoordinates.pointCoordinates p (decodedPoint csharp p large a b limit verified point member) = some point := by
  obtain ⟨xRange, yRange, _, _⟩ := SEAPointScanMeaning.computed_valid csharp p large a b limit verified point member
  simp only [decodedPoint, AffineCanonicalCoordinates.pointCoordinates, AffineCanonicalCoordinates.exportCoordinates,
    AffinePointArithmetic.encode, Option.map_some, ZMod.val_natCast, Nat.mod_eq_of_lt xRange, Nat.mod_eq_of_lt yRange]

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (verified : Bool) :
    Report (Option (SEAMatchingPreparationWork.Prepared (groupCurve csharp p a b).Point)) :=
  let entry := SEAPointPreparationEntry.compute csharp p a b limit verified
  match found : entry.scan.points with
  | [] => ⟨none, entry.work + 1⟩
  | coordinates :: _ =>
      let point := decodedPoint csharp p large a b limit verified coordinates (by rw [found]; exact List.mem_cons_self)
      let prepared := SEAMatchingPreparationWork.compute csharp p entry.coefficients.a entry.coefficients.b point trace base observations limit
      ⟨prepared.value, entry.work + prepared.work + 3⟩

def budget (csharp : Bool) (p : Nat) (a b trace : Int) (base : Nat) (observations : List Observation) (limit : Nat) : Nat :=
  SEAPointPreparationEntry.budget csharp p a b limit + SEAMatchingPreparationWork.budget p trace base observations limit + 3

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (verified : Bool) (ready : PrimeReady observations base)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp p large a b trace base observations limit verified).work ≤ budget csharp p a b trace base observations limit := by
  have entry := SEAPointPreparationEntry.complete_cost csharp p a b limit verified
  obtain ⟨aCanonical, bCanonical⟩ := SEAPointPreparationEntry.canonical_coefficients csharp p a b limit verified
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · rename_i coordinates rest found
    let point := decodedPoint csharp p large a b limit verified coordinates (by rw [found]; exact List.mem_cons_self)
    have prepared := SEAMatchingPreparationWork.complete_cost csharp p
      (SEAGroupEntryWork.compute csharp p a b).a (SEAGroupEntryWork.compute csharp p a b).b aCanonical bCanonical point
      trace base observations limit ready nonempty
    dsimp only [budget]
    dsimp only [point] at prepared
    dsimp only [SEAPointPreparationEntry.compute] at entry ⊢
    omega

theorem empty_scan_defers (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (verified : Bool)
    (empty : (SEAPointPreparationEntry.compute csharp p a b limit verified).scan.points = []) :
    (compute csharp p large a b trace base observations limit verified).value = none ∧
      (compute csharp p large a b trace base observations limit verified).work =
        (SEAPointPreparationEntry.compute csharp p a b limit verified).work + 1 := by
  unfold compute
  dsimp only
  split
  · exact ⟨rfl, rfl⟩
  · rename_i coordinates rest found
    rw [found] at empty
    cases empty

theorem prepared_from_generated_point (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (verified : Bool)
    (state : SEAMatchingPreparationWork.Prepared (groupCurve csharp p a b).Point)
    (returned : (compute csharp p large a b trace base observations limit verified).value = some state) :
    ∃ coordinates ∈ (SEAPointPreparationEntry.compute csharp p a b limit verified).scan.points,
      ∃ member : coordinates ∈ (SEAPointPreparationEntry.compute csharp p a b limit verified).scan.points,
        (SEAMatchingPreparationWork.compute csharp p (SEAGroupEntryWork.compute csharp p a b).a
          (SEAGroupEntryWork.compute csharp p a b).b (decodedPoint csharp p large a b limit verified coordinates member)
          trace base observations limit).value = some state := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i coordinates rest found
    have member : coordinates ∈ (SEAPointPreparationEntry.compute csharp p a b limit verified).scan.points := by
      rw [found]; exact List.mem_cons_self
    exact ⟨coordinates, member, member, returned⟩

end Cryptopals.SEAMatchingGeneratedEntry
