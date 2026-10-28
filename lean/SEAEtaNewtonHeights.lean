import SEAEtaNewtonSum
import SEASeriesDivisionWork
import SEASeriesMultiplyWork

set_option autoImplicit false

/-! Original-input linear Newton height envelopes. They apply to every
source-order raw total prefix, before exactness or unit acceptance, for
both retained-series and polynomial recovery. -/
namespace Cryptopals.SEAEtaNewtonHeights

open SEASeriesReductionWork

def slope (sourceBits precision stages : Nat) : Nat := sourceBits+precision.size+stages.size+1

def coefficientBits (sourceBits precision stages index : Nat) : Nat :=
  1+index*slope sourceBits precision stages

def productBits (sourceBits precision stages index term : Nat) : Nat :=
  term*sourceBits+coefficientBits sourceBits precision stages (index-term)+precision.size

theorem base_coefficient (sourceBits precision stages : Nat) : coefficientBits sourceBits precision stages 0=1 := by
  simp only [coefficientBits,Nat.zero_mul,Nat.add_zero]

theorem coefficient_mono (sourceBits precision stages before after : Nat) (within : before ≤ after) :
    coefficientBits sourceBits precision stages before ≤ coefficientBits sourceBits precision stages after := by
  exact Nat.add_le_add_left (Nat.mul_le_mul_right _ within) _

theorem term_reserves_sum_bits (sourceBits precision stages index term : Nat)
    (positive : 0 < term) (within : term ≤ index) :
    productBits sourceBits precision stages index term+stages.size ≤ index*slope sourceBits precision stages := by
  have split : term*slope sourceBits precision stages+(index-term)*slope sourceBits precision stages=
      index*slope sourceBits precision stages := by rw [← Nat.add_mul,Nat.add_sub_of_le within]
  have reserve : precision.size+stages.size+1 ≤ term*(precision.size+stages.size+1) := by
    simpa only [Nat.one_mul] using Nat.mul_le_mul_right (precision.size+stages.size+1) (show 1 ≤ term by omega)
  dsimp only [productBits,coefficientBits,slope] at *
  nlinarith

theorem term_height (sourceBits precision stages index term : Nat)
    (positive : 0 < term) (within : term ≤ index) :
    productBits sourceBits precision stages index term ≤ index*slope sourceBits precision stages-stages.size := by
  have := term_reserves_sum_bits sourceBits precision stages index term positive within
  omega

theorem integer_product_bounds (context : Context) (left right : List Int)
    (sourceBits precision stages index term retained : Nat)
    (mode : context.modulus=none) (fits : retained ≤ precision)
    (hl : Bounded left (term*sourceBits))
    (hr : Bounded right (coefficientBits sourceBits precision stages (index-term))) :
    Bounded (SEASeriesMultiplyWork.multiply context left right retained).values
      (productBits sourceBits precision stages index term) := by
  have bound := SEASeriesMultiplyWork.result_bounds context left right (term*sourceBits)
    (coefficientBits sourceBits precision stages (index-term)) retained hl hr
  have clipped := Nat.size_le_size fits
  intro value member
  have cell := bound value member
  simp only [outputBits,mode,SEASeriesMultiplyWork.width] at cell
  dsimp only [productBits]
  omega

theorem integer_total_prefix (values : List Int) (sourceBits precision stages index count : Nat)
    (fits : values.length ≤ stages)
    (bounded : Bounded values (index*slope sourceBits precision stages-stages.size))
    (positive : 0 < index) :
    (SEAEtaNewtonSum.run (values.take count) 0).value.natAbs.size ≤ index*slope sourceBits precision stages := by
  have reserve : stages.size ≤ index*slope sourceBits precision stages := by
    have one := Nat.mul_le_mul_right (slope sourceBits precision stages) (show 1 ≤ index by omega)
    dsimp only [slope] at *
    nlinarith
  have envelope := SEAEtaNewtonSum.uniform_envelope values _ stages fits bounded
  have width : index*slope sourceBits precision stages-stages.size+stages.size=index*slope sourceBits precision stages := by omega
  rw [width] at envelope
  apply SEAEtaNewtonSum.prefix_bits _ (values.drop count) 0 _
  simpa only [List.take_append_drop,Int.natAbs_zero,Nat.zero_add] using envelope

theorem integer_total_cost (values : List Int) (sourceBits precision stages index : Nat)
    (fits : values.length ≤ stages)
    (bounded : Bounded values (index*slope sourceBits precision stages-stages.size))
    (positive : 0 < index) :
    (SEAEtaNewtonSum.run values 0).work ≤ values.length*SEAEtaNewtonSum.stepBudget (index*slope sourceBits precision stages)+1 := by
  have reserve : stages.size ≤ index*slope sourceBits precision stages := by
    have one := Nat.mul_le_mul_right (slope sourceBits precision stages) (show 1 ≤ index by omega)
    dsimp only [slope] at *
    nlinarith
  apply SEAEtaNewtonSum.complete_cost
  have envelope := SEAEtaNewtonSum.uniform_envelope values _ stages fits bounded
  simpa only [Int.natAbs_zero,Nat.zero_add,Nat.sub_add_cancel reserve] using envelope

theorem modular_total_prefix (values : List Int) (p stages count : Nat)
    (fits : values.length ≤ stages) (bounded : Bounded values p.size) :
    (SEAEtaNewtonSum.run (values.take count) 0).value.natAbs.size ≤ p.size+stages.size := by
  apply SEAEtaNewtonSum.prefix_bits _ (values.drop count) 0 _
  simpa only [List.take_append_drop,Int.natAbs_zero,Nat.zero_add] using
    SEAEtaNewtonSum.uniform_envelope values p.size stages fits bounded

theorem modular_total_cost (values : List Int) (p stages : Nat)
    (fits : values.length ≤ stages) (bounded : Bounded values p.size) :
    (SEAEtaNewtonSum.run values 0).work ≤ values.length*SEAEtaNewtonSum.stepBudget (p.size+stages.size)+1 := by
  apply SEAEtaNewtonSum.complete_cost
  simpa only [Int.natAbs_zero,Nat.zero_add] using
    SEAEtaNewtonSum.uniform_envelope values p.size stages fits bounded

theorem integer_quotient_bound (context : Context) (value answer : Int) (sourceBits precision stages index : Nat)
    (mode : context.modulus=none) (bounded : value.natAbs.size ≤ index*slope sourceBits precision stages)
    (returned : SEASeriesDivisionWork.compute context (-value) index=some answer) :
    answer.natAbs.size ≤ coefficientBits sourceBits precision stages index := by
  have bound := SEASeriesDivisionWork.output_bits context (-value) index _ answer
    (by simpa only [Int.natAbs_neg] using bounded) returned
  simp only [outputBits,mode] at bound
  dsimp only [coefficientBits]
  omega

theorem modular_quotient_bound (context : Context) (value answer : Int) (p divisor : Nat)
    (mode : context.modulus=some p)
    (returned : SEASeriesDivisionWork.compute context (-value) divisor=some answer) :
    answer.natAbs.size ≤ p.size := by
  have bound := SEASeriesDivisionWork.output_bits context (-value) divisor (-value).natAbs.size answer (Nat.le_refl _) returned
  simpa only [outputBits,mode] using bound

end Cryptopals.SEAEtaNewtonHeights
