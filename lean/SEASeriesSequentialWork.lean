import SEASeriesUnitConstants
import SEAEtaPowerStreams

set_option autoImplicit false

/-! Retained left-to-right series powers. Unlike binary exponentiation,
the generator keeps the preceding product and performs one multiplication
per stage. Reached heights and all work use only the original factor. -/
namespace Cryptopals.SEASeriesSequentialWork

open SEASeriesReductionWork SEASeriesPowerSchedule

def bits (context : Context) (precision factorBits stage : Nat) : Nat :=
  match context.modulus with
  | none => 1+stage*(factorBits+precision.size)
  | some _ => seedHeight context 1

structure Report where
  values : List Int
  work : Nat
  products : Nat

def compute (context : Context) (factor : List Int) (precision : Nat) : Nat → Report
  | 0 => ⟨SEASeriesPowerWork.one precision,precision+4,0⟩
  | i+1 =>
      let previous := compute context factor precision i
      let made := SEASeriesMultiplyWork.multiply context previous.values factor precision
      ⟨made.values,previous.work+made.work+3,previous.products+1⟩

def budget (context : Context) (precision factorBits stages : Nat) : Nat :=
  precision+4+∑ i∈Finset.range stages,
    (SEASeriesMultiplyWork.budget context (bits context precision factorBits i) factorBits precision+3)

theorem initial_bits (context : Context) (precision factorBits : Nat) :
    1≤bits context precision factorBits 0 := by
  cases mode : context.modulus with
  | none => simp only [bits,mode,Nat.zero_mul,Nat.add_zero,le_refl]
  | some p => simpa only [bits,mode] using (seed_bounds context 1).2.1

theorem bits_mono (context : Context) (precision factorBits before after : Nat) (order : before≤after) :
    bits context precision factorBits before≤bits context precision factorBits after := by
  cases mode : context.modulus with
  | none => simpa only [bits,mode] using Nat.add_le_add_left (Nat.mul_le_mul_right (factorBits+precision.size) order) 1
  | some p => simp only [bits,mode,le_refl]

theorem next_bits (context : Context) (precision factorBits stage : Nat) :
    outputBits context (SEASeriesMultiplyWork.width (bits context precision factorBits stage) factorBits precision)≤
      bits context precision factorBits (stage+1) := by
  cases mode : context.modulus with
  | none => simp only [bits,outputBits,mode,SEASeriesMultiplyWork.width,Nat.add_mul,Nat.one_mul]; omega
  | some p =>
      have field := (seed_bounds context 1).2.2
      simpa only [bits,outputBits,modulusBits,mode,Option.map_some,Option.getD_some] using field

theorem integer_height (context : Context) (precision factorBits stage : Nat) (mode : context.modulus=none) :
    bits context precision factorBits stage=1+stage*(factorBits+precision.size) := by rw [bits,mode]

theorem modular_height (context : Context) (precision factorBits stage p : Nat) (mode : context.modulus=some p) :
    bits context precision factorBits stage=seedHeight context 1 := by rw [bits,mode]

theorem output_length (context : Context) (factor : List Int) (precision stages : Nat) (positive : 0<precision) :
    (compute context factor precision stages).values.length=precision := by
  cases stages with
  | zero => exact SEASeriesPowerWork.one_length precision positive
  | succ i => exact SEASeriesMultiplyWork.result_length context _ factor precision

theorem output_bounds (context : Context) (factor : List Int) (precision factorBits stages : Nat)
    (bounded : Bounded factor factorBits) :
    Bounded (compute context factor precision stages).values (bits context precision factorBits stages) := by
  induction stages with
  | zero => exact SEASeriesPowerWork.one_bounded precision _ (initial_bits context precision factorBits)
  | succ i ih =>
      exact bounded_mono _ _ _ (SEASeriesMultiplyWork.result_bounds context _ factor _ factorBits precision ih bounded)
        (next_bits context precision factorBits i)

theorem products_exact (context : Context) (factor : List Int) (precision stages : Nat) :
    (compute context factor precision stages).products=stages := by
  induction stages with
  | zero => rfl
  | succ i ih => simp only [compute,ih]

theorem budget_next (context : Context) (precision factorBits stage : Nat) :
    budget context precision factorBits (stage+1)=budget context precision factorBits stage+
      SEASeriesMultiplyWork.budget context (bits context precision factorBits stage) factorBits precision+3 := by
  simp only [budget,Finset.sum_range_succ]
  omega

theorem complete_cost (context : Context) (factor : List Int) (precision factorBits stages : Nat)
    (bounded : Bounded factor factorBits) :
    (compute context factor precision stages).work≤budget context precision factorBits stages := by
  induction stages with
  | zero => simp only [compute,budget,Finset.range_zero,Finset.sum_empty,Nat.add_zero,le_refl]
  | succ i ih =>
      have made := SEASeriesMultiplyWork.complete_cost context (compute context factor precision i).values factor
        (bits context precision factorBits i) factorBits precision (output_bounds context factor precision factorBits i bounded) bounded
      rw [compute,budget_next]
      dsimp only
      omega

theorem raw_prefix_bounds (context : Context) (factor : List Int) (precision factorBits stage n completed : Nat)
    (bounded : Bounded factor factorBits) (inside : n<precision) :
    (SEASeriesDotWork.run ((SEASeriesMultiplyWork.terms
      (compute context factor precision stage).values factor n).take completed) 0).value.natAbs.size≤
      SEASeriesMultiplyWork.width (bits context precision factorBits stage) factorBits precision :=
  SEASeriesMultiplyWork.partial_cell_bits (compute context factor precision stage).values factor
    (bits context precision factorBits stage) factorBits precision n completed
    (output_bounds context factor precision factorBits stage bounded) bounded inside

theorem constant_one (context : Context) (factor : List Int) (precision stages : Nat)
    (positive : 0<precision) (head : factor.getD 0 0=1) :
    (compute context factor precision stages).values.getD 0 0=1 := by
  induction stages with
  | zero => rfl
  | succ i ih => exact SEASeriesUnitConstants.product_one context _ factor precision positive ih head

end Cryptopals.SEASeriesSequentialWork
