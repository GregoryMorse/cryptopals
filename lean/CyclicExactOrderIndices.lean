import CyclicAffineFibers
import Mathlib.Data.Nat.Totient
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Data.Rat.Cast.Order
import Init.Data.List.Find

/-! Ordered enumeration and exact counts of the orders on a finite cyclic orbit. -/

namespace Cryptopals.CyclicExactOrderIndices

def indexOrder (period index : Nat) : Nat :=
  period / period.gcd index

theorem index_order_dvd (period index : Nat) : indexOrder period index ∣ period :=
  Nat.div_dvd_of_dvd (Nat.gcd_dvd_left period index)

theorem index_order_pos (period index : Nat) (positive : 0 < period) : 0 < indexOrder period index :=
  Nat.div_pos (Nat.le_of_dvd positive (Nat.gcd_dvd_left period index))
    (Nat.gcd_pos_of_pos_left index positive)

theorem order_parameterization (period order : Nat) (periodPositive : 0 < period)
    (orderPositive : 0 < order) (divides : order ∣ period) (index : Fin period) :
    indexOrder period index.val = order ↔
      ∃ unit : Fin order, (period / order) * unit.val = index.val ∧ order.Coprime unit.val := by
  let step := period / order
  have stepPositive : 0 < step := Nat.div_pos (Nat.le_of_dvd periodPositive divides) orderPositive
  have periodProduct : step * order = period := Nat.div_mul_cancel divides
  constructor
  · intro hasOrder
    have gcdProduct := Nat.div_mul_cancel (Nat.gcd_dvd_left period index.val)
    change period / period.gcd index.val = order at hasOrder
    rw [hasOrder] at gcdProduct
    have gcdEqual : period.gcd index.val = step := by
      apply mul_left_cancel₀ orderPositive.ne'
      exact gcdProduct.trans (by rw [Nat.mul_comm order step, periodProduct])
    have stepDivides : step ∣ index.val := gcdEqual ▸ Nat.gcd_dvd_right period index.val
    let unit := index.val / step
    have indexProduct : step * unit = index.val := Nat.mul_div_cancel_left' stepDivides
    have unitBound : unit < order := (Nat.div_lt_iff_lt_mul stepPositive).2 (by
      rw [Nat.mul_comm order step, periodProduct]
      exact index.isLt)
    have gcdFactored : period.gcd index.val = step * order.gcd unit :=
      (congrArg₂ Nat.gcd periodProduct.symm indexProduct.symm).trans (Nat.gcd_mul_left _ _ _)
    have coprime : order.Coprime unit := by
      change order.gcd unit = 1
      apply mul_left_cancel₀ stepPositive.ne'
      rw [← gcdFactored, gcdEqual, Nat.mul_one]
    exact ⟨⟨unit, unitBound⟩, indexProduct, coprime⟩
  · rintro ⟨unit, indexProduct, coprime⟩
    have gcdFactored : period.gcd index.val = step * order.gcd unit.val :=
      (congrArg₂ Nat.gcd periodProduct.symm indexProduct.symm).trans (Nat.gcd_mul_left _ _ _)
    rw [coprime, Nat.mul_one] at gcdFactored
    rw [indexOrder, gcdFactored, ← periodProduct, Nat.mul_div_cancel_left order stepPositive]

private noncomputable def exactOrderEquiv (period order : Nat) (periodPositive : 0 < period)
    (orderPositive : 0 < order) (divides : order ∣ period) :
    {unit : Fin order // order.Coprime unit.val} ≃
      {index : Fin period // indexOrder period index.val = order} := by
  let step := period / order
  have stepPositive : 0 < step := Nat.div_pos (Nat.le_of_dvd periodPositive divides) orderPositive
  have periodProduct : step * order = period := Nat.div_mul_cancel divides
  let place (unit : {unit : Fin order // order.Coprime unit.val}) :
      {index : Fin period // indexOrder period index.val = order} := by
    let index : Fin period := ⟨step * unit.val.val, by
      rw [← periodProduct]
      exact Nat.mul_lt_mul_of_pos_left unit.val.isLt stepPositive⟩
    exact ⟨index, (order_parameterization period order periodPositive orderPositive divides index).2
      ⟨unit.val, rfl, unit.property⟩⟩
  refine Equiv.ofBijective place ⟨?_, ?_⟩
  · intro first second equal
    have same := congrArg (fun index : {index : Fin period // indexOrder period index.val = order} =>
      index.val.val) equal
    change step * first.val.val = step * second.val.val at same
    exact Subtype.ext (Fin.ext (mul_left_cancel₀ stepPositive.ne' same))
  · intro index
    obtain ⟨unit, placed, coprime⟩ :=
      (order_parameterization period order periodPositive orderPositive divides index.val).1 index.property
    exact ⟨⟨unit, coprime⟩, Subtype.ext (Fin.ext placed)⟩

theorem exact_order_card (period order : Nat) (positive : 0 < period) :
    Nat.card {index : Fin period // indexOrder period index.val = order} =
      if 0 < order ∧ order ∣ period then order.totient else 0 := by
  by_cases admitted : 0 < order ∧ order ∣ period
  · rw [ite_eq_left admitted, Nat.totient_eq_card_lt_and_coprime]
    let toNat : {unit : Fin order // order.Coprime unit.val} ≃ {unit : Nat // unit < order ∧ order.Coprime unit} :=
      { toFun := fun unit => ⟨unit.val.val, unit.val.isLt, unit.property⟩
        invFun := fun unit => ⟨⟨unit.val, unit.property.1⟩, unit.property.2⟩
        left_inv := fun unit => Subtype.ext (Fin.ext rfl)
        right_inv := fun unit => Subtype.ext rfl }
    exact (Nat.card_congr (exactOrderEquiv period order positive admitted.1 admitted.2).symm).trans
      (Nat.card_congr toNat)
  · rw [ite_eq_right admitted]
    let : IsEmpty {index : Fin period // indexOrder period index.val = order} :=
      ⟨fun index => admitted (index.property ▸
        ⟨index_order_pos period index.val.val positive, index_order_dvd period index.val.val⟩)⟩
    exact Nat.card_of_isEmpty

theorem cyclic_order_card {G : Type*} [AddCommGroup G] [Finite G] (point : G) (order : Nat) :
    Nat.card {index : Fin (addOrderOf point) // addOrderOf (index.val • point) = order} =
      if 0 < order ∧ order ∣ addOrderOf point then order.totient else 0 := by
  exact (Nat.card_congr (Equiv.subtypeEquivRight (fun index : Fin (addOrderOf point) => by
      rw [CyclicAffineFibers.scaled_order, indexOrder]))).trans
    (exact_order_card (addOrderOf point) order (addOrderOf_pos point))

def leastIndex (period order : Nat) : Nat :=
  if order = 1 then 0 else period / order

theorem least_index_valid (period order : Nat) (positive : 0 < period)
    (admitted : 0 < order ∧ order ∣ period) :
    leastIndex period order < period ∧ indexOrder period (leastIndex period order) = order := by
  by_cases one : order = 1
  · rw [leastIndex, ite_eq_left one, one]
    exact ⟨positive, by rw [indexOrder, Nat.gcd_zero_right, Nat.div_self positive]⟩
  · rw [leastIndex, ite_eq_right one]
    have large : 1 < order := by omega
    have stepPositive := Nat.div_pos (Nat.le_of_dvd positive admitted.2) admitted.1
    have bound : period / order < period := by
      have strict := Nat.mul_lt_mul_of_pos_left large stepPositive
      simpa only [Nat.mul_one, Nat.div_mul_cancel admitted.2] using strict
    refine ⟨bound, (order_parameterization period order positive admitted.1 admitted.2 ⟨_, bound⟩).2 ?_⟩
    exact ⟨⟨1, large⟩, Nat.mul_one _, Nat.coprime_one_right order⟩

theorem least_index_le (period order : Nat) (positive : 0 < period)
    (admitted : 0 < order ∧ order ∣ period) (index : Fin period)
    (hasOrder : indexOrder period index.val = order) :
    leastIndex period order ≤ index.val := by
  by_cases one : order = 1
  · simp [leastIndex, one]
  · rw [leastIndex, ite_eq_right one]
    obtain ⟨unit, placed, coprime⟩ :=
      (order_parameterization period order positive admitted.1 admitted.2 index).1 hasOrder
    have unitPositive : 0 < unit.val := by
      by_contra! notPositive
      have zero : unit.val = 0 := Nat.eq_zero_of_le_zero notPositive
      change order.gcd unit.val = 1 at coprime
      rw [zero, Nat.gcd_zero_right] at coprime
      exact one coprime
    rw [← placed]
    simpa only [Nat.mul_one] using Nat.mul_le_mul_left (period / order) (Nat.succ_le_of_lt unitPositive)

def firstIndex (period order : Nat) : Option Nat :=
  (List.range period).findIdx? (fun index => decide (indexOrder period index = order))

theorem first_index_complete (period order : Nat) (positive : 0 < period) :
    firstIndex period order =
      if 0 < order ∧ order ∣ period then some (leastIndex period order) else none := by
  by_cases admitted : 0 < order ∧ order ∣ period
  · rw [ite_eq_left admitted, firstIndex, List.findIdx?_eq_some_iff_getElem]
    obtain ⟨bound, valid⟩ := least_index_valid period order positive admitted
    refine ⟨by simpa only [List.length_range] using bound, ?_, ?_⟩
    · simpa only [List.getElem_range, decide_eq_true_eq] using valid
    · intro j smaller
      simp only [List.getElem_range, decide_eq_true_eq]
      intro hasOrder
      exact (Nat.not_le.mpr smaller) (least_index_le period order positive admitted
        ⟨j, smaller.trans bound⟩ hasOrder)
  · rw [ite_eq_right admitted, firstIndex, List.findIdx?_eq_none_iff]
    intro index _
    have different : indexOrder period index ≠ order := by
      intro hasOrder
      exact admitted (hasOrder ▸ ⟨index_order_pos period index positive, index_order_dvd period index⟩)
    simp [different]

def examinedCount (period order : Nat) : Nat :=
  match firstIndex period order with
  | some index => index + 1
  | none => period

theorem examined_count (period order : Nat) (positive : 0 < period) :
    examinedCount period order =
      (if 0 < order ∧ order ∣ period then leastIndex period order + 1 else period) ∧
      examinedCount period order ≤ period := by
  by_cases admitted : 0 < order ∧ order ∣ period
  · refine ⟨by simp [examinedCount, first_index_complete period order positive, admitted], ?_⟩
    simpa [examinedCount, first_index_complete period order positive, admitted] using
      (Nat.succ_le_of_lt (least_index_valid period order positive admitted).1)
  · simp [examinedCount, first_index_complete period order positive, admitted]

theorem all_miss_tuple_card (period order draws : Nat) (positive : 0 < period) :
    Nat.card (Fin draws → {index : Fin period // indexOrder period index.val ≠ order}) =
      (period - (if 0 < order ∧ order ∣ period then order.totient else 0)) ^ draws := by
  rw [Nat.card_eq_fintype_card, Fintype.card_fun, Fintype.card_fin,
    Fintype.card_subtype_compl (fun index : Fin period => indexOrder period index.val = order),
    Fintype.card_fin, ← Nat.card_eq_fintype_card, exact_order_card period order positive]

theorem whole_tuple_card (period draws : Nat) :
    Nat.card (Fin draws → Fin period) = period ^ draws := by
  rw [Nat.card_eq_fintype_card, Fintype.card_fun, Fintype.card_fin, Fintype.card_fin]

theorem uniform_failure_mass (period order draws : Nat) (positive : 0 < period) :
    (Nat.card {sample : Fin draws → Fin period //
      ∀ i, indexOrder period (sample i).val ≠ order} : ℚ) /
        (Nat.card (Fin draws → Fin period) : ℚ) =
      ((period - (if 0 < order ∧ order ∣ period then order.totient else 0) : Nat) : ℚ) ^ draws /
        (period : ℚ) ^ draws := by
  let failedTuples : {sample : Fin draws → Fin period // ∀ i, indexOrder period (sample i).val ≠ order} ≃
      (Fin draws → {index : Fin period // indexOrder period index.val ≠ order}) :=
    { toFun := fun sample i => ⟨sample.val i, sample.property i⟩
      invFun := fun sample => ⟨fun i => (sample i).val, fun i => (sample i).property⟩
      left_inv := fun _ => Subtype.ext rfl
      right_inv := fun sample => funext (fun i => Subtype.ext (rfl : (sample i).val = (sample i).val)) }
  rw [Nat.card_congr failedTuples, all_miss_tuple_card period order draws positive,
    whole_tuple_card period draws, Nat.cast_pow, Nat.cast_pow]

end Cryptopals.CyclicExactOrderIndices
