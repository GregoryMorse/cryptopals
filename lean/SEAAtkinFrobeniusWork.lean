import SEAAtkinFrobeniusCallsWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-input quotient/Frobenius-cache envelope. The only
inputs are the canonical monic polynomial and requested iteration counts.
The constructor, initial power, all extensions and all calls are executed. -/
namespace Cryptopals.SEAAtkinFrobeniusWork

open SchoofSignedProductWork SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork SEAAtkinFrobeniusCallsWork

def cap (requests : List Nat) : Nat := max 1 (largest requests)

noncomputable def compute (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) : SEAAtkinFrobeniusCallsWork.Report :=
  let seed := SEAAtkinFrobeniusSeedWork.compute host p input
  let result := calls host p input requests seed.state
  {result with cost := seed.cost+result.cost}

def budget (host : Bool) (p degree : Nat) (requests : List Nat) : Nat :=
  SEAAtkinFrobeniusSeedWork.budget host p degree+
    ((cap requests-1)*growthBudget host p degree (cap requests)+
      totalOnes requests*selectionBudget host p degree (cap requests)+
        totalBits requests*SEAAtkinFrobeniusScanBounds.roundBudget (cap requests)+
          requests.length*setupBudget degree (cap requests)+1)

theorem length_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (compute host p input requests).state.powers.length=cap requests := by
  exact (SEAAtkinFrobeniusCallsWork.length_max host p input requests _).trans
    (by rw [SEAAtkinFrobeniusSeedWork.length_exact]; rfl)

theorem extensions_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (compute host p input requests).extensions=cap requests-1 := by
  have balance := SEAAtkinFrobeniusCallsWork.extensions_balance host p input requests (SEAAtkinFrobeniusSeedWork.compute host p input).state
  have finalLength := length_exact host p input requests
  rw [SEAAtkinFrobeniusSeedWork.length_exact] at balance
  change (compute host p input requests).state.powers.length=1+(compute host p input requests).extensions at balance
  omega

theorem selected_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (compute host p input requests).selected=totalOnes requests :=
  SEAAtkinFrobeniusCallsWork.selected_exact host p input requests _

theorem rounds_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (compute host p input requests).rounds=totalBits requests :=
  SEAAtkinFrobeniusCallsWork.rounds_exact host p input requests _

theorem output_length (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (compute host p input requests).values.length=requests.length :=
  SEAAtkinFrobeniusCallsWork.output_length host p input requests _

theorem bounded (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (∀ values∈(compute host p input requests).values,Bounded p.size input.initial.length values) ∧
      BoundedRuntime p input.initial.length (compute host p input requests).state := by
  have initial := SEAAtkinFrobeniusSeedWork.bounded host p input
  have closed := SEAAtkinFrobeniusCallsWork.closed host p (cap requests) input requests
    (SEAAtkinFrobeniusSeedWork.compute host p input).state
    (by rw [SEAAtkinFrobeniusSeedWork.length_exact]; exact Nat.le_max_left _ _)
    (Nat.le_max_right _ _) initial
  exact ⟨closed.1,closed.2.1⟩

theorem reciprocal (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    Reciprocal p input.initial (compute host p input requests).state.cache :=
  SEAAtkinFrobeniusCallsWork.reciprocal host p input requests _ (SEAAtkinFrobeniusSeedWork.reciprocal host p input)

theorem complete_cost (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (compute host p input requests).cost≤budget host p input.initial.length requests := by
  have seedCost := SEAAtkinFrobeniusSeedWork.complete_cost host p input
  have closed := SEAAtkinFrobeniusCallsWork.closed host p (cap requests) input requests
    (SEAAtkinFrobeniusSeedWork.compute host p input).state
    (by rw [SEAAtkinFrobeniusSeedWork.length_exact]; exact Nat.le_max_left _ _)
    (Nat.le_max_right _ _) (SEAAtkinFrobeniusSeedWork.bounded host p input)
  have callsCost := closed.2.2
  change (calls host p input requests (SEAAtkinFrobeniusSeedWork.compute host p input).state).cost≤_ at callsCost
  change _≤(compute host p input requests).extensions*growthBudget host p input.initial.length (cap requests)+
    (compute host p input requests).selected*selectionBudget host p input.initial.length (cap requests)+
      totalBits requests*SEAAtkinFrobeniusScanBounds.roundBudget (cap requests)+
        requests.length*setupBudget input.initial.length (cap requests)+1 at callsCost
  rw [extensions_exact,selected_exact] at callsCost
  exact Nat.add_le_add seedCost callsCost

end Cryptopals.SEAAtkinFrobeniusWork
