import SEAAtkinCandidateDiscriminantWork
import SEAModularRootPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! Boolean projection of the actual Legendre helper on its reached odd
prime domain. Its raw input is normalized by the executed handwritten
power routine. All helper controls and returned-symbol comparisons are
charged, including untaken comparisons conservatively. -/
namespace Cryptopals.SEAAtkinCandidateLegendreWork

open SchoofCrtStepWork SEAModularRootPowerWork

def powered (host : Bool) (ell : Nat) (raw : Int) := SEAFieldPowerWork.compute host ell raw (eulerExponent ell)
def symbol (ell : Nat) (power : Int) : Int := if power=((ell-1 : Nat) : Int) then -1 else power

structure Report where
  nonsquare : Bool
  value : Int
  cost : Nat

def compute (host : Bool) (ell : Nat) (raw : Int) : Report :=
  let power := powered host ell raw
  let returned := symbol ell power.value
  ⟨decide (power.value=((ell-1 : Nat) : Int)),returned,
    power.cost+legendreControls ell power.value.toNat+charge returned (-1)+3⟩

def budget (ell inputBits : Nat) : Nat := SEAFieldPowerWork.budget ell inputBits ell.size+
  legendreControlBudget ell+(2*(ell.size+1)+1)^2+3

attribute [local irreducible] SEAFieldPowerWork.compute SEAFieldPowerWork.budget

theorem power_canonical (host : Bool) (ell : Nat) (positive : 0<ell) (raw : Int) :
    0≤(powered host ell raw).value ∧ (powered host ell raw).value<ell :=
  SEAFieldPowerWork.compute_canonical host ell positive raw _

theorem returned_bits (host : Bool) (ell : Nat) (positive : 0<ell) (raw : Int) :
    (compute host ell raw).value.natAbs.size≤ell.size+1 := by
  have bits := SEAFieldPowerWork.compute_bits host ell positive raw (eulerExponent ell)
  change (symbol ell (powered host ell raw).value).natAbs.size≤ell.size+1
  unfold symbol
  split
  · simp
  · exact bits.trans (by omega)

theorem complete_cost (host : Bool) (ell inputBits : Nat) [Fact (Nat.Prime ell)] (raw : Int)
    (bounded : raw.natAbs.size ≤ inputBits) : (compute host ell raw).cost≤budget ell inputBits := by
  have positive := (Fact.out : Nat.Prime ell).pos
  have power : (powered host ell raw).cost≤SEAFieldPowerWork.budget ell inputBits ell.size :=
    SEAFieldPowerWork.complete_cost host ell inputBits ell.size (eulerExponent ell) positive raw bounded (euler_exponent_bits ell)
  have canonical := power_canonical host ell positive raw
  have control := legendre_controls_cost ell (powered host ell raw).value.toNat (by omega)
  have returned := returned_bits host ell positive raw
  have comparison := charge_bound (compute host ell raw).value (-1) (ell.size+1) returned
    (by change 1≤ell.size+1; omega)
  change (powered host ell raw).cost+legendreControls ell (powered host ell raw).value.toNat+
    charge (compute host ell raw).value (-1)+3≤_
  unfold budget
  omega

theorem nonsquare_iff_negative (host : Bool) (ell : Nat) (raw : Int) (large : 2<ell) :
    (compute host ell raw).nonsquare=true ↔ (compute host ell raw).value = -1 := by
  have canonical := power_canonical host ell (by omega) raw
  change decide ((powered host ell raw).value=((ell-1 : Nat) : Int))=true ↔ symbol ell (powered host ell raw).value = -1
  rw [decide_eq_true_eq]
  unfold symbol
  by_cases same : (powered host ell raw).value=((ell-1 : Nat) : Int)
  · simp only [same,↓reduceIte]
  · simp only [same,↓reduceIte,false_iff]
    omega

theorem host_values_agree (ell : Nat) (positive : 0<ell) (raw : Int) :
    (compute false ell raw).value=(compute true ell raw).value ∧
      (compute false ell raw).nonsquare=(compute true ell raw).nonsquare := by
  have same := SEAFieldPowerWork.host_agreement ell positive raw (eulerExponent ell)
  change symbol ell (powered false ell raw).value=symbol ell (powered true ell raw).value ∧
    decide ((powered false ell raw).value=((ell-1 : Nat) : Int))=decide ((powered true ell raw).value=((ell-1 : Nat) : Int))
  change (powered false ell raw).value=(powered true ell raw).value at same
  rw [same]
  exact ⟨rfl,rfl⟩

end Cryptopals.SEAAtkinCandidateLegendreWork
