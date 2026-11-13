import SEAUniformMatchingScan
import SEAResolvedMatchingWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform matching plus every reached additional-point filter and final
singleton selection. The declared point-count envelope replaces observed
filtered lengths; discarded/empty filtering work remains included. -/
namespace Cryptopals.SEAUniformResolvedMatching

open SEAUniformRows SEAControllerFallback SEAControllerExactCompletion
open AffinePointArithmetic SEAGroupArithmeticWork

def price (p count maximum bound limit points : Nat) : Nat :=
  SEAUniformMatchingScan.price p count maximum bound limit+
    SEAFilteredSelectionWork.budget p bound.size limit points+2*points+6

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point) (rest : List (curve (a : ZMod p) (b : ZMod p)).Point)
    (trace : Int) (base bound limit count maximum points : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations)
    (traceWidth : trace.natAbs.size ≤ SEAUniformCrtPreparation.width count maximum)
    (baseWidth : base.size ≤ SEAUniformCrtPreparation.width count maximum) (pointCount : rest.length ≤ points)
    (ready : PrimeReady observations base) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (SEAResolvedMatchingWork.compute csharp p a b first rest trace base bound observations limit).work ≤
      price p count maximum bound limit points := by
  have matched := SEAUniformMatchingScan.complete_cost csharp p a b aCanonical bCanonical first trace base bound limit count maximum
    observations bounded traceWidth baseWidth ready nonempty
  have counted := SEAMatchGeneratedCompletion.counter_bound csharp p a b first trace base bound observations limit ready
  unfold SEAResolvedMatchingWork.compute
  dsimp only
  split
  · dsimp only [price]
    omega
  · dsimp only [price]
    omega
  · rename_i values returned
    obtain ⟨length, _, widths⟩ := SEAMatchGeneratedCompletion.returned_properties csharp p a b first trace base bound observations limit ready values returned
    have filtered := (SEAFilteredSelectionWork.complete_cost csharp p a b limit aCanonical bCanonical rest values
      (SEAMatchGeneratedScanWork.compute csharp p a b first trace base bound observations limit).counter bound.size
      (by omega) counted widths).trans
      (SEAUniformGroupPrices.filtered_budget p bound.size limit rest.length points pointCount)
    dsimp only [price]
    omega

end Cryptopals.SEAUniformResolvedMatching
