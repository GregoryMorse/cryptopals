import EuclidInverseWork
import SchoofIntBridge

set_option autoImplicit false

/-! The CRT inverse has a large accumulated integer as its first input.
Only the initial reduction depends on that integer's size; every generated
Euclid state and signed coefficient is bounded by the new auxiliary modulus.
The returned option is the existing manual inverse, including rejection. -/
namespace Cryptopals.SchoofCrtInverseWork

open EuclidCoefficientInvariant EuclidInverseTrace EuclidInverseWork EuclideanWorkBound

theorem mixed_division_charge (left right leftBits rightBits : Nat)
    (hl : left.size ≤ leftBits) (hr : right.size ≤ rightBits) :
    divisionCharge left right ≤ (leftBits + rightBits + 1) ^ 2 := by
  unfold divisionCharge
  nlinarith

def budget (valueBits modulusBits : Nat) : Nat :=
  EuclidInverseWork.budget modulusBits + (valueBits + modulusBits + 1) ^ 2 +
    2 * (2 * modulusBits + 1) ^ 2 + 3 * (modulusBits + 1) + 20

theorem wrapper_cost_bound (value modulus valueBits modulusBits : Nat)
    (positive : 0 < modulus) (hv : value.size ≤ valueBits)
    (hm : modulus.size ≤ modulusBits) :
    wrapperCost value modulus ≤ budget valueBits modulusBits := by
  have within := Nat.size_le.mp hm
  have first := mixed_division_charge value modulus valueBits modulusBits hv hm
  have valid := initial_valid value modulus positive
  have last := division_charge_bound (terminal (initial value modulus)).oldS.natAbs
    modulus modulusBits ((terminal_valid modulus _ valid).oldSBound.trans_lt within) within
  have core := initial_cost value modulus modulusBits positive within
  unfold wrapperCost budget
  omega

theorem terminal_refines_manual (state : State) :
    ((terminal state).oldR, (terminal state).oldS) =
      SchoofIntBridge.extendedInverseLoop state.oldR state.r state.oldS state.s := by
  rcases state with ⟨oldR, r, oldS, s⟩
  induction r using Nat.strong_induction_on generalizing oldR oldS s with
  | h r ih =>
      rw [terminal, SchoofIntBridge.extendedInverseLoop]
      split
      · rfl
      next nonzero =>
        exact ih (oldR % r) (Nat.mod_lt _ (Nat.pos_of_ne_zero nonzero)) r s
          (oldS - ((oldR / r : Nat) : Int) * s)

def inverse (value modulus : Nat) : Option Int :=
  let final := terminal (initial value modulus)
  if final.oldR = 1 then some (final.oldS % (modulus : Int)) else none

theorem inverse_eq_manual_nat (value modulus : Nat) :
    inverse value modulus = SchoofIntBridge.manualInverseNat modulus value := by
  have same := terminal_refines_manual (initial value modulus)
  have first := congrArg Prod.fst same
  have second := congrArg Prod.snd same
  change (terminal (initial value modulus)).oldR =
    (SchoofIntBridge.extendedInverseLoop (value % modulus) modulus 1 0).1 at first
  change (terminal (initial value modulus)).oldS =
    (SchoofIntBridge.extendedInverseLoop (value % modulus) modulus 1 0).2 at second
  dsimp only [inverse, SchoofIntBridge.manualInverseNat]
  rw [first, second]

theorem inverse_eq_manual_int (value modulus : Nat) :
    inverse value modulus = SchoofIntBridge.manualInverseInt modulus (value : Int) := by
  rw [inverse_eq_manual_nat]
  simp only [SchoofIntBridge.manualInverseInt, ← Int.natCast_emod, Int.toNat_natCast]
  simp only [SchoofIntBridge.manualInverseNat, Nat.mod_mod]

theorem returned_canonical (value modulus : Nat) (positive : 0 < modulus)
    (result : Int) (returned : inverse value modulus = some result) :
    0 ≤ result ∧ result < (modulus : Int) := by
  dsimp only [inverse] at returned
  split at returned
  · have same := Option.some.inj returned
    rw [← same]
    exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩
  · contradiction

theorem generated_trace_bounds (value modulus valueBits modulusBits : Nat)
    (positive : 0 < modulus) (hv : value.size ≤ valueBits)
    (hm : modulus.size ≤ modulusBits) :
    wrapperCost value modulus ≤ budget valueBits modulusBits ∧
      ∀ state ∈ trace (initial value modulus),
        state.oldR.size ≤ modulusBits ∧ state.r.size ≤ modulusBits ∧
          state.oldS.natAbs.size ≤ modulusBits ∧ state.s.natAbs.size ≤ modulusBits :=
  ⟨wrapper_cost_bound value modulus valueBits modulusBits positive hv hm,
    initial_trace_binary_bounds value modulus modulusBits positive (Nat.size_le.mp hm)⟩

end Cryptopals.SchoofCrtInverseWork
