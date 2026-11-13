import SEAMatchingGeneratedEntry
import SEAObservationStepContext
import Mathlib.GroupTheory.OrderOfElement

set_option autoImplicit false
set_option Elab.async false

/-! The actual once-only point scan supplies all later resolve points.
Decoding is representation erasure of its canonical source tuples, not
a new point search or a favorable supplied point list. Lagrange's theorem
derives every needed annihilator from the original curve cardinality. -/
namespace Cryptopals.SEAControllerPointEntry

open SEAObservationStepContext AffinePointArithmetic

variable {p : Nat} [Fact (Nat.Prime p)]

theorem large (config : Configuration p) : 2 < p := by
  have valid := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  omega

abbrev groupCurve (config : Configuration p) :=
  SEAMatchingGeneratedEntry.groupCurve config.csharp p config.a config.b

def points (config : Configuration p) (limit : Nat) : List (groupCurve config).Point := by
  let : (curve (config.a : ZMod p) (config.b : ZMod p)).IsElliptic :=
    SEAObservationCurveEntry.fresh_curve_isElliptic config.csharp p config.a config.b config.accepted
  exact (SEAPointPreparationEntry.compute config.csharp p config.a config.b limit config.verifyObservations).scan.points.attach.map
    (fun point => SEAMatchingGeneratedEntry.decodedPoint config.csharp p (large config) config.a config.b
      limit config.verifyObservations point.val point.property)

theorem point_count (config : Configuration p) (limit : Nat) :
    (points config limit).length =
      (SEAPointPreparationEntry.compute config.csharp p config.a config.b limit config.verifyObservations).scan.points.length := by
  simp only [points, List.length_map, List.length_attach]

theorem count_bound (config : Configuration p) (limit : Nat) :
    (points config limit).length ≤ min p p.size := by
  rw [point_count]
  obtain ⟨pointBound, attempts⟩ := SEAPointPreparationEntry.point_and_attempt_bounds config.csharp p config.a config.b
    limit config.verifyObservations
  exact pointBound.trans attempts

theorem actual_coordinates (config : Configuration p) (limit : Nat) (point : (groupCurve config).Point)
    (member : point ∈ points config limit) :
    ∃ coordinates ∈ (SEAPointPreparationEntry.compute config.csharp p config.a config.b limit config.verifyObservations).scan.points,
      AffineCanonicalCoordinates.pointCoordinates p point = some coordinates := by
  let : (curve (config.a : ZMod p) (config.b : ZMod p)).IsElliptic :=
    SEAObservationCurveEntry.fresh_curve_isElliptic config.csharp p config.a config.b config.accepted
  obtain ⟨selected, _, same⟩ := List.mem_map.mp member
  rw [← same]
  exact ⟨selected.val, selected.property,
    SEAMatchingGeneratedEntry.decoded_coordinates config.csharp p (large config) config.a config.b
      limit config.verifyObservations selected.val selected.property⟩

theorem actual_cardinality (config : Configuration p) :
    Nat.card (groupCurve config).Point =
      Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point := by
  change Nat.card (SEAMatchingGeneratedEntry.groupCurve config.csharp p config.a config.b).Point = _
  unfold SEAMatchingGeneratedEntry.groupCurve
  rw [SEAGroupEntryWork.same_curve]
  rfl

theorem all_point_orders (config : Configuration p) (point : (groupCurve config).Point) :
    ((p : Int)+1-trace config) • point = 0 := by
  have scalar : (p : Int)+1-trace config = (Nat.card (groupCurve config).Point : Int) := by
    unfold trace SchoofGeneralFrobenius.actualTrace
    rw [actual_cardinality]
    omega
  rw [scalar, natCast_zsmul]
  exact card_nsmul_eq_zero'

theorem complete_cost (config : Configuration p) (limit : Nat) :
    (SEAPointPreparationEntry.compute config.csharp p config.a config.b limit config.verifyObservations).work ≤
      SEAPointPreparationEntry.budget config.csharp p config.a config.b limit :=
  SEAPointPreparationEntry.complete_cost config.csharp p config.a config.b limit config.verifyObservations

end Cryptopals.SEAControllerPointEntry
