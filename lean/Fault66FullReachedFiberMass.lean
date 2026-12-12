import Fault66FullTableCurveMass
import Fault66ReachedCellGoodMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The curve's good-output count is charged against every raw table,
including tables on which the bounded scalar sampler rejects all words. -/
namespace Cryptopals.Fault66FullReachedFiberMass

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FullTableRoom
open Cryptopals.Fault66FullTableCurveMass
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.FiniteFreeTailGoodMass
open Cryptopals.Fault66SourceTrialBridge

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * half)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

theorem raw_table_count :
    (Finset.univ : Finset RawTable).card = (2 * half) ^ 256 := by
  rw [Finset.card_univ, Fintype.card_fun, Fintype.card_fin,
    Fintype.card_fin]

theorem curve_fiber_good_count_all_tables
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) (priorEq : frame.prior = inputs) :
    (Finset.univ : Finset RawTable).card *
        (reachedWorldFiber inputs known).card ≤
      4097 * (liftedFreshGood frame
        (fiberEvent inputs known)).card := by
  rw [raw_table_count, ← event_worlds_eq_reached_world_fiber]
  exact full_table_curve_fiber_bound frame (fiberEvent inputs known)
    (fiber_event_determined frame inputs known priorEq)
    (fiber_event_nonempty inputs known)

theorem curve_fiber_good_subset_all_tables
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) :
    liftedFreshGood frame (fiberEvent inputs known) ⊆
      (Finset.univ : Finset RawTable).product
        (reachedWorldFiber inputs known) := by
  exact (curve_fiber_good_subset frame inputs known).trans
    (Finset.product_subset_product (Finset.subset_univ _)
      (Finset.Subset.rfl))

theorem full_reached_free_tail_mass
    {Old Tail : Type*} [Fintype Tail] [Nonempty Tail]
    [MeasurableSpace ((Old × Tail) × (RawTable × World))]
    [MeasurableSingletonClass ((Old × Tail) × (RawTable × World))]
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) (priorEq : frame.prior = inputs)
    (old : Old) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(admittedCell (Tail := Tail) old
        (Finset.univ : Finset RawTable)
        (reachedWorldFiber inputs known)) :
        Set ((Old × Tail) × (RawTable × World)))).real
        (↑(goodCell (Tail := Tail) old
          (liftedFreshGood frame (fiberEvent inputs known))) :
          Set ((Old × Tail) × (RawTable × World))) := by
  classical
  have tablesPositive :
      0 < (Finset.univ : Finset RawTable).card := by
    rw [raw_table_count]
    positivity
  have worldsPositive : 0 < (reachedWorldFiber inputs known).card := by
    apply Finset.card_pos.mpr
    exact ⟨known, (mem_reached_world_fiber inputs known known).mpr
      (by intro input member; rfl)⟩
  have tailPositive : 0 < Fintype.card Tail :=
    Fintype.card_pos_iff.mpr inferInstance
  have cellPositive :
      0 < (admittedCell (Tail := Tail) old
        (Finset.univ : Finset RawTable)
        (reachedWorldFiber inputs known)).card := by
    rw [admitted_cell_card]
    exact Nat.mul_pos tailPositive
      (Nat.mul_pos tablesPositive worldsPositive)
  exact admitted_cell_good_mass old
    (Finset.univ : Finset RawTable)
    (reachedWorldFiber inputs known)
    (liftedFreshGood frame (fiberEvent inputs known))
    (curve_fiber_good_subset_all_tables frame inputs known)
    (curve_fiber_good_count_all_tables frame inputs known priorEq)
    cellPositive

end Cryptopals.Fault66FullReachedFiberMass
