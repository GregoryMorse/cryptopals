import SEAUniformCrtPreparation
import SEAUniformGroupPrices

set_option autoImplicit false
set_option Elab.async false

/-! Uniform full matching preparation: guarded CRT construction, the
actual three scalar calls, then ordered full-point bucket construction.
The public cost uses only original row/width envelopes and matching limit. -/
namespace Cryptopals.SEAUniformMatchingPreparation

open SEAUniformRows SEAControllerFallback SEAControllerExactCompletion
open AffinePointArithmetic SEAGroupArithmeticWork

def price (p count maximum traceBits baseBits limit : Nat) : Nat :=
  SEAUniformCrtPreparation.price count maximum traceBits baseBits limit+
    SEAUniformGroupPrices.setupPrice p traceBits baseBits (SEAUniformCrtPreparation.width count maximum)+
    SEAMatchingTableWork.buildBudget p (SEAUniformCrtPreparation.width count maximum) limit limit+5

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base limit count maximum traceBits baseBits : Nat)
    (observations : List Observation) (bounded : Bounded count maximum observations)
    (traceWidth : trace.natAbs.size ≤ traceBits) (baseWidth : base.size ≤ baseBits)
    (ready : PrimeReady observations base) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (SEAMatchingPreparationWork.compute csharp p a b point trace base observations limit).work ≤
      price p count maximum traceBits baseBits limit := by
  have crt := SEAUniformCrtPreparation.complete_cost csharp count maximum traceBits baseBits limit trace base observations
    bounded traceWidth baseWidth ready nonempty
  have grouped := groups_bounded count maximum observations bounded
  have leftWidth := product_size count maximum _ grouped.1
  have rightWidth := product_size count maximum _ grouped.2
  unfold SEAMatchingPreparationWork.compute
  dsimp only
  split
  · dsimp only [price]
    omega
  · rename_i state returned
    obtain ⟨leftMod, rightMod, leftWidths, _⟩ := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state returned
    have lengths := SEACrtPreparationProgram.accepted_lengths csharp trace base observations limit ready state returned
    have left : state.leftMod.size ≤ SEAUniformCrtPreparation.width count maximum := by rw [leftMod]; exact leftWidth
    have right : state.rightMod.size ≤ SEAUniformCrtPreparation.width count maximum := by rw [rightMod]; exact rightWidth
    have setup := (SEAMatchingSetupWork.complete_cost csharp p a b aCanonical bCanonical point trace base state.leftMod state.rightMod).trans
      (SEAUniformGroupPrices.setup_budget p trace base state.leftMod state.rightMod traceBits baseBits
        (SEAUniformCrtPreparation.width count maximum) traceWidth baseWidth left right)
    let context := (SEAMatchingSetupWork.compute csharp p a b point trace base state.leftMod state.rightMod).value
    have built := SEAMatchingTableWork.build_complete_cost csharp p a b limit aCanonical bCanonical context.q context.g1 state.lefts []
      state.leftMod.size leftWidths (by simp; omega) (by simp [SEAPointBucketWork.entries]; omega)
    have table := built.trans (SEAUniformGroupPrices.table_budget p state.leftMod.size
      (SEAUniformCrtPreparation.width count maximum) limit state.lefts.length left (by omega))
    dsimp only [price]
    dsimp only [context] at table
    omega

end Cryptopals.SEAUniformMatchingPreparation
