import SEAUniformResolvedMatching
import SEAUniformSingletonPrices
import SEAResolveProgramWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete resolver price in original count/maximum/public settings.
All source gates, centering, full products, no-point deferrals and complete
or aborted matching are included. No favorable prime type is a premise. -/
namespace Cryptopals.SEAUniformResolvePrices

open SEAUniformRows SEAControllerFallback SEAControllerExactCompletion SEAControllerSingletonState59
open AffinePointArithmetic SEAGroupArithmeticWork

def price (p count maximum bound limit points : Nat) : Nat :=
  let room := SEAUniformCrtPreparation.width count maximum
  SEAUniformSingletonPrices.singletonPrice count maximum+SEAUniformFinishPrices.productPrice count maximum room+
    SEAUniformSingletonPrices.guardsPrice room room bound points+SEAUniformSingletonPrices.centerPrice room room bound+
    SEAUniformResolvedMatching.price p count maximum bound limit points+7

theorem complete_cost (csharp verified certified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation)
    (bound limit count maximum pointCount : Nat) (bounded : Bounded count maximum observations)
    (pointBound : points.length ≤ pointCount) (ready : PrimeReady observations 1)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (SEAResolveProgramWork.compute csharp verified certified p a b points observations bound limit).work ≤
      price p count maximum bound limit pointCount := by
  have partitioned := SEAUniformSingletonPrices.singleton_complete_cost csharp count maximum observations bounded
  obtain ⟨traceWidth, modulusWidth, remaining⟩ := singleton_parameters csharp count maximum observations bounded ready
  have fullWidth := product_size count maximum observations bounded
  have product := (SEARestrictionProductWork.complete_cost (restrictions observations) (singleState observations).2).trans
    (SEAUniformFinishPrices.product_budget (singleState observations).2 (SEAUniformCrtPreparation.width count maximum)
      count maximum (restrictions observations) remaining modulusWidth)
  have guards := SEAUniformSingletonPrices.guards_budget (singleState observations).2 (SEAControllerPrimePartition59.product observations)
    bound points.length (SEAUniformCrtPreparation.width count maximum) (SEAUniformCrtPreparation.width count maximum)
    pointCount modulusWidth fullWidth pointBound
  have centered := (SEAResolvePreludeWork.center_complete_cost (singleState observations).1 (singleState observations).2 bound).trans
    (SEAUniformSingletonPrices.center_budget (singleState observations).1 (singleState observations).2 bound
      (SEAUniformCrtPreparation.width count maximum) (SEAUniformCrtPreparation.width count maximum) traceWidth modulusWidth)
  have remainingNonempty : ∀ item ∈ restrictions observations, 1 ≤ item.candidates.length :=
    fun item member => nonempty item (List.mem_filter.mp member).1
  unfold SEAResolveProgramWork.compute
  split
  · dsimp only [price]
    omega
  · dsimp only
    rw [SEACrtSingletonWork.source_result csharp observations ready]
    dsimp only
    rw [SEAResolveCrtDomain.computed_full_product observations]
    split
    · dsimp only [price]
      omega
    · split
      · dsimp only [price]
        omega
      · cases points with
        | nil => dsimp only [price]; omega
        | cons first rest =>
            have length : rest.length ≤ pointCount := by simp only [List.length_cons] at pointBound; omega
            have matching := SEAUniformResolvedMatching.complete_cost csharp p a b aCanonical bCanonical first rest
              (singleState observations).1 (singleState observations).2 bound limit count maximum pointCount (restrictions observations)
              remaining traceWidth modulusWidth length (SEAResolveCrtDomain.remaining_ready observations ready) remainingNonempty
            dsimp only [price]
            omega

end Cryptopals.SEAUniformResolvePrices
