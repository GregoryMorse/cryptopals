import SEAAtkinFrobeniusWork
import SEAAtkinFrobeniusCallsMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Fresh original-input construction, retained cache and every output
array have Frobenius meaning over every field extension of the prime
field. Both host schedules return literally identical canonical arrays. -/
namespace Cryptopals.SEAAtkinFrobeniusMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusCallsWork SEAAtkinFrobeniusWork
open SEAAtkinMutableCache SEAAtkinSourceCache

theorem source_pair (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    ((SEAAtkinFrobeniusWork.compute host p input requests).state.powers,
      (SEAAtkinFrobeniusWork.compute host p input requests).values)=
        (towerPrefix p input.initial (cap requests),requests.map (sourcePower p input.initial)) :=
  SEAAtkinFrobeniusCallsMeaning.from_prefix host p input requests 1 (SEAAtkinFrobeniusSeedWork.compute host p input).state
    (SEAAtkinFrobeniusSeedWork.reciprocal host p input) (SEAAtkinFrobeniusSeedMeaning.seed_prefix host p input) (by decide)

theorem values_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (SEAAtkinFrobeniusWork.compute host p input requests).values=requests.map (sourcePower p input.initial) :=
  congrArg Prod.snd (source_pair host p input requests)

theorem powers_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (SEAAtkinFrobeniusWork.compute host p input requests).state.powers=towerPrefix p input.initial (cap requests) :=
  congrArg Prod.fst (source_pair host p input requests)

theorem host_values_agree (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (SEAAtkinFrobeniusWork.compute false p input requests).values=(SEAAtkinFrobeniusWork.compute true p input requests).values := by
  rw [values_exact,values_exact]

theorem host_powers_agree (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat) :
    (SEAAtkinFrobeniusWork.compute false p input requests).state.powers=(SEAAtkinFrobeniusWork.compute true p input requests).state.powers := by
  rw [powers_exact,powers_exact]

theorem output_at_root (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat)
    (index : Nat) (within : index<requests.length) (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K) (rootOfFiber : aeval root (denote p (input.initial++[1]))=0) :
    aeval root (denote p ((SEAAtkinFrobeniusWork.compute host p input requests).values[index]'(
      by rw [SEAAtkinFrobeniusWork.output_length]; exact within)))=
        root^(Nat.card (ZMod p))^(requests[index]) := by
  have data := SEAAtkinFiberInput.appended_unit_fiber p input.initial
  simp only [values_exact,List.getElem_map]
  exact source_power_at_root p K (denote p (input.initial++[1])) input.initial data.1 data.2.1.symm data.2.2 rfl
    requests[index] root rootOfFiber

theorem cache_at_root (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (requests : List Nat)
    (bit : Nat) (within : bit<cap requests) (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K) (rootOfFiber : aeval root (denote p (input.initial++[1]))=0) :
    aeval root (denote p (SEAAtkinFrobeniusWork.compute host p input requests).state.powers[bit]!)=
      root^(Nat.card (ZMod p))^(2^bit) := by
  have data := SEAAtkinFiberInput.appended_unit_fiber p input.initial
  rw [powers_exact,tower_prefix_index_of_lt p input.initial (cap requests) bit within]
  exact source_tower_at_root p K (denote p (input.initial++[1])) input.initial data.1 data.2.1.symm data.2.2 rfl
    bit root rootOfFiber

end Cryptopals.SEAAtkinFrobeniusMeaning
