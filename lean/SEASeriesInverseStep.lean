import SEASeriesInverseBounds
import SEASeriesStreams

set_option autoImplicit false

/-! The actual clipped unit-inverse row, including zero products. It reads
only the already filled prefix. Every arithmetic price and temporary is
derived from its two input arrays; loop invariants are composed separately. -/
namespace Cryptopals.SEASeriesInverseStep

open SEASeriesReductionWork SEASeriesStreams

def terms (input filled : List Int) : List (Int×Int) :=
  List.ofFn (fun i : Fin (min filled.length (input.length-1)) =>
    (input.getD (i+1) 0,filled.getD (filled.length-1-i) 0))

structure Report where
  values : List Int
  work : Nat
  products : Nat

def step (context : Context) (input filled : List Int) : Report :=
  let made := SEASeriesDotWork.full (terms input filled) 0
  let value := -made.value
  ⟨filled++[normalize context value],made.work+made.value.natAbs.size+cost context value+filled.length+6,made.products⟩

def width (inputBits filledBits capacity : Nat) : Nat := inputBits+filledBits+capacity.size
def budget (context : Context) (inputBits filledBits capacity : Nat) : Nat :=
  capacity*SEASeriesDotWork.stepBudget (width inputBits filledBits capacity)+
    SEASeriesReductionWork.budget context (width inputBits filledBits capacity)+width inputBits filledBits capacity+capacity+7

theorem terms_length (input filled : List Int) : (terms input filled).length=min filled.length (input.length-1) := List.length_ofFn

theorem read_indices (inputLength filledLength i : Nat) (inside : i<min filledLength (inputLength-1)) :
    i+1< inputLength ∧ filledLength-1-i<filledLength := by omega

theorem output_length (context : Context) (input filled : List Int) :
    (step context input filled).values.length=filled.length+1 := by simp only [step,List.length_append,List.length_singleton]

theorem product_count (context : Context) (input filled : List Int) :
    (step context input filled).products=min filled.length (input.length-1) := by
  exact (SEASeriesDotWork.full_products (terms input filled) 0).trans (terms_length input filled)

theorem operand_bounds (input filled : List Int) (inputBits filledBits : Nat)
    (hi : Bounded input inputBits) (hf : Bounded filled filledBits) :
    ∀ pair∈terms input filled, pair.1.natAbs.size≤ inputBits ∧ pair.2.natAbs.size≤filledBits := by
  intro pair member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  exact ⟨getD_bits input inputBits (i+1) hi,getD_bits filled filledBits _ hf⟩

theorem mass_envelope (input filled : List Int) (inputBits filledBits capacity : Nat)
    (hi : Bounded input inputBits) (hf : Bounded filled filledBits) (fits : filled.length≤capacity) :
    SEASeriesDotWork.mass (terms input filled)<2^width inputBits filledBits capacity :=
  SEASeriesDotWork.uniform_envelope _ inputBits filledBits capacity
    (by rw [terms_length]; exact (Nat.min_le_left _ _).trans fits) (operand_bounds input filled inputBits filledBits hi hf)

theorem raw_bits (input filled : List Int) (inputBits filledBits capacity : Nat)
    (hi : Bounded input inputBits) (hf : Bounded filled filledBits) (fits : filled.length≤capacity) :
    (SEASeriesDotWork.full (terms input filled) 0).value.natAbs.size≤width inputBits filledBits capacity := by
  apply SEASeriesDotWork.full_prefix_bits _ [] 0
  simpa only [List.append_nil,Int.natAbs_zero,Nat.zero_add] using mass_envelope input filled inputBits filledBits capacity hi hf fits

theorem complete_cost (context : Context) (input filled : List Int) (inputBits filledBits capacity : Nat)
    (hi : Bounded input inputBits) (hf : Bounded filled filledBits) (fits : filled.length≤capacity) :
    (step context input filled).work≤budget context inputBits filledBits capacity := by
  have operands := operand_bounds input filled inputBits filledBits hi hf
  have dots := SEASeriesDotWork.full_complete_cost (terms input filled) 0 (width inputBits filledBits capacity)
    (by intro pair member; have := operands pair member; unfold width; exact ⟨by omega,by omega⟩)
    (by simpa only [Int.natAbs_zero,Nat.zero_add] using mass_envelope input filled inputBits filledBits capacity hi hf fits)
  have raw := raw_bits input filled inputBits filledBits capacity hi hf fits
  have reduced := SEASeriesReductionWork.complete_cost context (-(SEASeriesDotWork.full (terms input filled) 0).value) _
    (by simpa only [Int.natAbs_neg] using raw)
  have length : (terms input filled).length≤capacity := by rw [terms_length]; exact (Nat.min_le_left _ _).trans fits
  have scaled := Nat.mul_le_mul_right (SEASeriesDotWork.stepBudget (width inputBits filledBits capacity)) length
  unfold step budget
  dsimp only
  omega

theorem prefix_bits (input filled : List Int) (inputBits filledBits capacity prefixCount : Nat)
    (hi : Bounded input inputBits) (hf : Bounded filled filledBits) (fits : filled.length≤capacity) :
    (SEASeriesDotWork.full ((terms input filled).take prefixCount) 0).value.natAbs.size≤width inputBits filledBits capacity := by
  apply SEASeriesDotWork.full_prefix_bits _ ((terms input filled).drop prefixCount) 0
  simpa only [List.take_append_drop,Int.natAbs_zero,Nat.zero_add] using mass_envelope input filled inputBits filledBits capacity hi hf fits

variable {R : Type*} [CommRing R]

theorem total_mapped (f : Int→+*R) (input filled : List Int) :
    f (SEASeriesDotWork.total (terms input filled))=
      ∑ i : Fin filled.length, stream f input (i+1)*stream f filled (filled.length-1-i) := by
  simp only [SEASeriesDotWork.total,terms,List.map_ofFn,List.sum_ofFn,map_sum,map_mul,Function.comp_apply,stream]
  rw [Fin.sum_univ_eq_sum_range
    (fun i => f (input.getD (i+1) 0)*f (filled.getD (filled.length-1-i) 0)) (min filled.length (input.length-1)),
    Fin.sum_univ_eq_sum_range
      (fun i => f (input.getD (i+1) 0)*f (filled.getD (filled.length-1-i) 0)) filled.length]
  apply Finset.sum_subset (Finset.range_mono (Nat.min_le_left _ _))
  intro i within absent
  have index : i<filled.length := Finset.mem_range.mp within
  have outside : ¬i<min filled.length (input.length-1) := by simpa only [Finset.mem_range] using absent
  have missing : input.length≤ i+1 := by omega
  rw [List.getD_eq_default input (0 : Int) missing,map_zero,zero_mul]

theorem step_mapped (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input filled : List Int) :
    (step context input filled).values.map f=SEAEtaPhase.extendInverseArray (stream f input) (filled.map f) := by
  simp only [step,List.map_append,List.map_singleton,SEAEtaPhase.extendInverseArray,List.length_map]
  apply congrArg (fun value => filled.map f++[value])
  rw [preserves,map_neg,SEASeriesDotWork.full_value_erasure,zero_add,total_mapped]
  simp only [mapped_get]
  rw [Fin.sum_univ_eq_sum_range
    (fun i => stream f input (i+1)*stream f filled (filled.length-1-i)) filled.length,
    Fin.sum_univ_eq_sum_range
      (fun i => stream f input (i+1)*stream f filled (filled.length-1-i)) (filled.map f).length,
    List.length_map]

theorem integer_step (context : Context) (mode : context.modulus=none) (input filled : List Int) :
    (step context input filled).values=SEAEtaPhase.extendInverseArray (fun i => input.getD i 0) filled := by
  have same := step_mapped (RingHom.id Int) context (integer_normalization context mode) input filled
  change (step context input filled).values.map id=
    SEAEtaPhase.extendInverseArray (fun i => input.getD i 0) (filled.map id) at same
  simpa only [List.map_id] using same

theorem canonical_step (context : Context) (p : Nat) (mode : context.modulus=some p) (input filled : List Int)
    (old : ∀ value∈filled, 0≤value ∧ value<(p : Int)) :
    ∀ value∈(step context input filled).values, 0≤value ∧ value<(p : Int) := by
  intro value member
  simp only [step,List.mem_append,List.mem_singleton] at member
  rcases member with earlier | rfl
  · exact old value earlier
  · exact canonical context _ p mode

end Cryptopals.SEASeriesInverseStep
