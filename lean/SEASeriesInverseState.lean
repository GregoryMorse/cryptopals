import SEASeriesInverseStep

set_option autoImplicit false

/-! The unit-inverse loop derives its own reached coefficient bounds.
Integer states are identified with the computed recurrence; modular states
derive canonicality from every actual normalization. No safe-state or
already-computed coefficient bound is an external loop premise. -/
namespace Cryptopals.SEASeriesInverseState

open SEASeriesReductionWork

structure Valid (context : Context) (input filled : List Int) : Prop where
  positive : 0<filled.length
  integer : context.modulus=none → filled=SEAEtaPhase.collectInverseArray (fun i => input.getD i 0) (filled.length-1)
  modular : ∀ p, context.modulus=some p → ∀ value∈filled, 0≤value ∧ value<(p : Int)

def filledBits (context : Context) (capacity inputBits : Nat) : Nat :=
  match context.modulus with
  | none => (inputBits+1)*capacity+1
  | some p => p.size

theorem initial_valid (context : Context) (input : List Int) : Valid context input [1] := by
  constructor
  · decide
  · intro _; simp only [List.length_singleton,Nat.sub_self,SEAEtaPhase.collectInverseArray]
  · intro p mode value member
    have large := context.valid p mode
    have same : value=1 := by simpa only [List.mem_singleton] using member
    subst value
    constructor <;> omega

theorem step_valid (context : Context) (input filled : List Int) (valid : Valid context input filled) :
    Valid context input (SEASeriesInverseStep.step context input filled).values := by
  constructor
  · rw [SEASeriesInverseStep.output_length]; omega
  · intro mode
    rw [SEASeriesInverseStep.output_length]
    simp only [Nat.add_sub_cancel_right]
    rw [SEASeriesInverseStep.integer_step context mode]
    calc
      SEAEtaPhase.extendInverseArray (fun i => input.getD i 0) filled =
          SEAEtaPhase.extendInverseArray (fun i => input.getD i 0)
            (SEAEtaPhase.collectInverseArray (fun i => input.getD i 0) (filled.length-1)) :=
        congrArg (SEAEtaPhase.extendInverseArray (fun i => input.getD i 0)) (valid.integer mode)
      _ = SEAEtaPhase.collectInverseArray (fun i => input.getD i 0) (filled.length-1+1) := rfl
      _ = SEAEtaPhase.collectInverseArray (fun i => input.getD i 0) filled.length := by
        congr 1
        have := valid.positive
        omega
  · intro p mode
    exact SEASeriesInverseStep.canonical_step context p mode input filled (valid.modular p mode)

theorem derived_bounds (context : Context) (input filled : List Int) (inputBits capacity : Nat)
    (valid : Valid context input filled) (bounded : Bounded input inputBits) (fits : filled.length≤capacity) :
    Bounded filled (filledBits context capacity inputBits) := by
  cases mode : context.modulus with
  | none =>
      have bound := SEASeriesInverseBounds.finite_input_bounds input inputBits (filled.length-1) bounded
      rw [← valid.integer mode] at bound
      have index : filled.length-1≤capacity := by omega
      intro value member
      have old := bound value member
      simp only [filledBits,mode]
      exact old.trans (Nat.add_le_add_right (Nat.mul_le_mul_left _ index) _)
  | some p =>
      intro value member
      have canonical := valid.modular p mode value member
      simpa only [filledBits,mode] using SchoofCrtStepWork.canonical_bits value p p.size canonical (Nat.le_refl _)

end Cryptopals.SEASeriesInverseState
