import SEAFieldScalarWork

set_option autoImplicit false

/-! Complete signed manual-inverse work. The modulus guard and failed
coprimality check are priced without a successful-return premise. All
Euclidean states and unreduced coefficient products follow the existing
signed-coefficient invariant, for every modulus greater than one. -/
namespace Cryptopals.SEAFieldInverseWork

open SchoofCrtStepWork SEAFieldScalarWork
open EuclidCoefficientInvariant EuclidInverseTrace

structure Report where
  value : Option Int
  work : Nat

def start (csharp : Bool) (p : Nat) (value : Int) : State :=
  initial (normalize csharp p value).toNat p

def finish (csharp : Bool) (p : Nat) (state : State) : Option Int :=
  if state.oldR = 1 then some (normalize csharp p state.oldS) else none

def finalCost (csharp : Bool) (p : Nat) (state : State) : Nat :=
  charge state.oldR 1 +
    (if state.oldR = 1 then normalizeCost csharp p state.oldS else 0) + 4

def compute (csharp : Bool) (p : Nat) (value : Int) : Report :=
  if p ≤ 1 then ⟨none,charge p 1+3⟩ else
    let state := start csharp p value
    let last := terminal state
    ⟨finish csharp p last,
      charge p 1+normalizeCost csharp p value+EuclidInverseWork.cost state+
        finalCost csharp p last+8⟩

def budget (p inputBits : Nat) : Nat :=
  2*(2*(p.size+1)+1)^2 + normalizeBudget p inputBits+
    EuclidInverseWork.budget p.size+normalizeBudget p p.size+12

theorem start_exact (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    start csharp p value=initial (value % (p : Int)).toNat p := by
  simp only [start,normalize_exact csharp p positive]

theorem initial_valid (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    Valid p (start csharp p value) :=
  EuclidCoefficientInvariant.initial_valid _ p positive

theorem all_state_bounds (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    ∀ state ∈ trace (start csharp p value),
      state.oldR.size ≤ p.size ∧ state.r.size ≤ p.size ∧
        state.oldS.natAbs.size ≤ p.size ∧ state.s.natAbs.size ≤ p.size := by
  intro state member
  exact EuclidInverseWork.state_binary_bounds p state
    (trace_valid p _ (initial_valid csharp p positive value) state member)
    p.size (Nat.lt_size_self p)

theorem all_temporary_bounds (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    ∀ state ∈ trace (start csharp p value), state.r ≠ 0 →
      (state.oldR/state.r).size ≤ p.size ∧
        (state.oldR/state.r*state.r).size ≤ p.size ∧
        (((state.oldR/state.r : Nat) : Int)*state.s).natAbs.size ≤ p.size := by
  intro state member nonzero
  exact EuclidInverseWork.temporary_binary_bounds p state
    (trace_valid p _ (initial_valid csharp p positive value) state member)
    p.size (Nat.lt_size_self p) nonzero

theorem complete_cost (csharp : Bool) (p inputBits : Nat) (value : Int)
    (bounded : value.natAbs.size ≤ inputBits) :
    (compute csharp p value).work ≤ budget p inputBits := by
  have guard := charge_bound p 1 (p.size+1) (by simp) (by simp)
  change charge p 1 ≤ (2*(p.size+1)+1)^2 at guard
  unfold compute
  split
  · dsimp only
    unfold budget
    omega
  next large =>
    have positive : 0 < p := by omega
    have valid := initial_valid csharp p positive value
    have core := EuclidInverseWork.cost_binary_bound p _ valid p.size (Nat.lt_size_self p)
    have last := EuclidInverseWork.state_binary_bounds p _ (terminal_valid p _ valid)
      p.size (Nat.lt_size_self p)
    have lastCheck := charge_bound (terminal (start csharp p value)).oldR 1
      (p.size+1) (by simpa using last.1.trans (by omega : p.size ≤ p.size+1)) (by simp)
    have input := normalize_complete_cost csharp p inputBits positive value bounded
    have output := normalize_complete_cost csharp p p.size positive _ last.2.2.1
    dsimp only
    unfold finalCost budget
    split <;> omega

theorem rejects_small_modulus (csharp : Bool) (p : Nat) (small : p ≤ 1) (value : Int) :
    (compute csharp p value).value=none := by simp only [compute,small,ite_true]

theorem finish_manual (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    finish csharp p (terminal (start csharp p value))=
      SchoofIntBridge.manualInverseInt p value := by
  rw [start_exact csharp p positive value]
  unfold finish
  simp only [normalize_exact csharp p positive]
  exact SchoofCrtInverseWork.inverse_eq_manual_nat _ p

theorem source_refinement (csharp : Bool) (p : Nat) (value : Int) :
    (compute csharp p value).value=
      if p ≤ 1 then none else SchoofIntBridge.manualInverseInt p value := by
  unfold compute
  split
  · rfl
  next large => exact finish_manual csharp p (by omega) value

theorem host_agreement (p : Nat) (value : Int) :
    (compute false p value).value=(compute true p value).value := by
  rw [source_refinement,source_refinement]

theorem returned_canonical (csharp : Bool) (p : Nat) (value result : Int)
    (returned : (compute csharp p value).value=some result) :
    1 < p ∧ 0 ≤ result ∧ result < (p : Int) := by
  unfold compute at returned
  split at returned
  · contradiction
  next large =>
    dsimp only at returned
    unfold finish at returned
    split at returned
    · have equal := Option.some.inj returned
      rw [← equal]
      exact ⟨by omega,normalize_canonical csharp p (by omega) _⟩
    · contradiction

theorem returned_bits (csharp : Bool) (p : Nat) (value result : Int)
    (returned : (compute csharp p value).value=some result) :
    result.natAbs.size ≤ p.size :=
  canonical_bits result p p.size (returned_canonical csharp p value result returned).2 (Nat.le_refl _)

theorem finish_success_iff (csharp : Bool) (p : Nat) (positive : 0 < p) (value : Int) :
    (finish csharp p (terminal (start csharp p value))).isSome=true ↔
      Nat.Coprime (value % (p : Int)).toNat p := by
  rw [start_exact csharp p positive value]
  have refined := SchoofCrtInverseWork.terminal_refines_manual
    (initial (value % (p : Int)).toNat p)
  have gcd := SchoofIntBridge.extendedInverseLoop_gcd
    ((value % (p : Int)).toNat % p) p 1 0
  have first := congrArg Prod.fst refined
  change (terminal _).oldR=_ at first
  dsimp only [initial] at first
  rw [gcd] at first
  have sameGcd : ((value % (p : Int)).toNat % p).gcd p=(value % (p : Int)).toNat.gcd p := by
    exact (Nat.gcd_rec p (value % (p : Int)).toNat).symm.trans
      (Nat.gcd_comm p (value % (p : Int)).toNat)
  have finalGcd : (terminal (initial (value % (p : Int)).toNat p)).oldR=
      (value % (p : Int)).toNat.gcd p := by
    exact first.trans sameGcd
  simp only [finish,finalGcd]
  split <;> simp_all [Nat.Coprime]

theorem success_iff (csharp : Bool) (p : Nat) (value : Int) :
    (compute csharp p value).value.isSome=true ↔
      1 < p ∧ Nat.Coprime (value % (p : Int)).toNat p := by
  unfold compute
  split
  · simp_all
  next large =>
    dsimp only
    rw [finish_success_iff csharp p (by omega) value]
    simp only [show 1 < p by omega,true_and]

theorem prime_success (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (value : Int)
    (nonzero : (value : ZMod p) ≠ 0) :
    ∃ result, (compute csharp p value).value=some result ∧
      (value : ZMod p)*(result : ZMod p)=1 := by
  simp only [source_refinement,show ¬p ≤ 1 from not_le.mpr (Fact.out : Nat.Prime p).one_lt,ite_false]
  exact SchoofIntBridge.manualInverseInt_correct p value nonzero

theorem prime_zero_rejects (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (value : Int)
    (zero : (value : ZMod p)=0) : (compute csharp p value).value=none := by
  simp only [source_refinement,show ¬p ≤ 1 from not_le.mpr (Fact.out : Nat.Prime p).one_lt,ite_false]
  exact SchoofIntBridge.manualInverseInt_zero p value zero

theorem returned_field_inverse (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (value result : Int) (returned : (compute csharp p value).value=some result) :
    (result : ZMod p)=(value : ZMod p)⁻¹ := by
  by_cases zero : (value : ZMod p)=0
  · rw [prime_zero_rejects csharp p value zero] at returned
    contradiction
  · obtain ⟨other,found,law⟩ := prime_success csharp p value zero
    have equal := Option.some.inj (found.symm.trans returned)
    rw [equal] at law
    apply (mul_left_cancel₀ zero)
    rw [law,mul_inv_cancel₀ zero]

end Cryptopals.SEAFieldInverseWork
