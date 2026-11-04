import SEASeriesMultiplyWork
import SEAKernelSeriesPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Literal retained-power products: Python skips zero factors, whereas
SeaElkies.TruncatedMultiply in C# evaluates every pair. Both paths preserve
every reached column contribution in increasing left-index order. A common
original-input height envelope bounds all unreduced partial accumulators.
The control reserve conservatively includes slicing/copying and counters. -/
namespace Cryptopals.SEAKernelDenseProduct

open SEASeriesReductionWork

def coefficient (csharp : Bool) (left right : List Int) (n : Nat) : SEASeriesDotWork.Report :=
  if csharp then SEASeriesDotWork.full (SEASeriesMultiplyWork.terms left right n) 0
  else SEASeriesDotWork.run (SEASeriesMultiplyWork.terms left right n) 0

def controls (precision : Nat) : Nat :=
  SEASeriesMultiplyWork.controlBudget precision+
    8*(precision+1)^2*SEAKernelSeriesPrograms.counterBudget precision+8*precision+16

structure Report where
  values : List Int
  work : Nat

def raw (csharp : Bool) (left right : List Int) (precision : Nat) : Report :=
  ⟨List.ofFn (fun n : Fin precision => (coefficient csharp left right n).value),
    (List.ofFn (fun n : Fin precision => (coefficient csharp left right n).work)).sum+controls precision⟩

def budget (leftBits rightBits precision : Nat) : Nat :=
  precision*(precision*SEASeriesDotWork.stepBudget (SEASeriesMultiplyWork.width leftBits rightBits precision)+1)+controls precision

def products (csharp : Bool) (left right : List Int) (precision : Nat) : Nat :=
  ∑ n ∈ Finset.range precision, (coefficient csharp left right n).products

theorem fixed_precision_pairs (leftLength rightLength precision i j : Nat)
    (hl : leftLength=precision) (hr : rightLength=precision) :
    (i<min leftLength precision ∧ j<min rightLength (precision-i)) ↔ i+j<precision := by omega

theorem coefficient_value (csharp : Bool) (left right : List Int) (n : Nat) :
    (coefficient csharp left right n).value=SEAEtaPhase.convolutionCoefficient
      (fun i => left.getD i 0) (fun i => right.getD i 0) n := by
  cases csharp
  · exact SEASeriesMultiplyWork.coefficient_exact left right n
  · change (SEASeriesDotWork.full (SEASeriesMultiplyWork.terms left right n) 0).value=_
    rw [SEASeriesDotWork.full_value_erasure]
    simpa only [SEASeriesMultiplyWork.coefficient,SEASeriesDotWork.value_erasure,zero_add] using
      SEASeriesMultiplyWork.coefficient_exact left right n

theorem coefficient_bits (csharp : Bool) (left right : List Int) (leftBits rightBits precision n : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) (within : n<precision) :
    (coefficient csharp left right n).value.natAbs.size ≤ SEASeriesMultiplyWork.width leftBits rightBits precision := by
  rw [coefficient_value,← SEASeriesMultiplyWork.coefficient_exact]
  exact SEASeriesMultiplyWork.coefficient_bits left right leftBits rightBits precision n hl hr within

theorem coefficient_cost (csharp : Bool) (left right : List Int) (leftBits rightBits precision n : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) (within : n<precision) :
    (coefficient csharp left right n).work ≤ precision*SEASeriesDotWork.stepBudget
      (SEASeriesMultiplyWork.width leftBits rightBits precision)+1 := by
  cases csharp
  · exact SEASeriesMultiplyWork.coefficient_cost left right leftBits rightBits precision n hl hr within
  · have operands := SEASeriesMultiplyWork.terms_bounds left right leftBits rightBits n hl hr
    have done := SEASeriesDotWork.full_complete_cost (SEASeriesMultiplyWork.terms left right n) 0
      (SEASeriesMultiplyWork.width leftBits rightBits precision)
      (by intro pair member; have localBound := operands pair member; unfold SEASeriesMultiplyWork.width; exact ⟨by omega,by omega⟩)
      (by simpa only [Int.natAbs_zero,zero_add] using
        SEASeriesMultiplyWork.coefficient_envelope left right leftBits rightBits precision n hl hr within)
    rw [SEASeriesMultiplyWork.terms_length] at done
    exact done.trans (Nat.add_le_add_right (Nat.mul_le_mul_right _ (by omega : n+1 ≤ precision)) 1)

theorem csharp_products (left right : List Int) (n : Nat) : (coefficient true left right n).products=n+1 := by
  change (SEASeriesDotWork.full (SEASeriesMultiplyWork.terms left right n) 0).products=_
  rw [SEASeriesDotWork.full_products,SEASeriesMultiplyWork.terms_length]

theorem python_products_bound (left right : List Int) (n : Nat) : (coefficient false left right n).products ≤ n+1 := by
  have bound := SEASeriesDotWork.products_bound (SEASeriesMultiplyWork.terms left right n) 0
  rwa [SEASeriesMultiplyWork.terms_length] at bound

theorem raw_length (csharp : Bool) (left right : List Int) (precision : Nat) :
    (raw csharp left right precision).values.length=precision := List.length_ofFn

theorem raw_coefficient (csharp : Bool) (left right : List Int) (precision n : Nat) (within : n<precision) :
    (raw csharp left right precision).values.getD n 0=SEAEtaPhase.convolutionCoefficient
      (fun i => left.getD i 0) (fun i => right.getD i 0) n := by
  have cell : (raw csharp left right precision).values.getD n 0=(coefficient csharp left right n).value := by
    rw [List.getD_eq_getElem _ _ (by rw [raw_length]; exact within)]
    exact List.getElem_ofFn _
  rw [cell]
  exact coefficient_value csharp left right n

theorem raw_bounds (csharp : Bool) (left right : List Int) (leftBits rightBits precision : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    Bounded (raw csharp left right precision).values (SEASeriesMultiplyWork.width leftBits rightBits precision) := by
  intro value member
  obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
  exact coefficient_bits csharp left right leftBits rightBits precision n hl hr n.isLt

theorem raw_cost (csharp : Bool) (left right : List Int) (leftBits rightBits precision : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    (raw csharp left right precision).work ≤ budget leftBits rightBits precision := by
  have summed := Finset.sum_le_sum (fun n (_ : n∈(Finset.univ : Finset (Fin precision))) =>
    coefficient_cost csharp left right leftBits rightBits precision n hl hr n.isLt)
  simp only [Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul] at summed
  simpa only [raw,budget,List.sum_ofFn,Nat.cast_id] using Nat.add_le_add_right summed (controls precision)

theorem csharp_total_products (left right : List Int) (precision : Nat) :
    2*products true left right precision=precision*(precision+1) := by
  simp only [products,csharp_products]
  induction precision with
  | zero => simp
  | succ precision ih => rw [Finset.sum_range_succ]; nlinarith

theorem python_total_products_bound (left right : List Int) (precision : Nat) :
    products false left right precision ≤ products true left right precision := by
  apply Finset.sum_le_sum
  intro n _
  rw [csharp_products]
  exact python_products_bound left right n

theorem host_raw_values_agree (left right : List Int) (precision : Nat) :
    (raw false left right precision).values=(raw true left right precision).values := by
  apply List.ext_getElem (by rw [raw_length,raw_length])
  intro n leftRange rightRange
  have bound : n<precision := by rwa [raw_length] at leftRange
  have equal := (raw_coefficient false left right precision n bound).trans
    (raw_coefficient true left right precision n bound).symm
  simpa only [List.getD_eq_getElem _ _ leftRange,List.getD_eq_getElem _ _ rightRange] using equal

end Cryptopals.SEAKernelDenseProduct
