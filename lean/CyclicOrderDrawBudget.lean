import CyclicExactOrderIndices
import FiniteRationalProgress
import Mathlib.Algebra.Field.ZMod
import Mathlib.RingTheory.IntegralDomain

set_option autoImplicit false

/-! Explicit uniform draw bounds for obtaining a prescribed divisor order
in a finite cyclic group. The totient estimate uses only the number of
distinct prime factors and its elementary binary logarithm bound. -/
namespace Cryptopals.CyclicOrderDrawBudget

open scoped BigOperators

/-- The factors are distinct integers at least two. Removing the greatest
one gives the next inequality in the telescoping predecessor product. -/
theorem prod_le_card_mul_predecessors (s : Finset Nat) (valid : ∀ p ∈ s, 2 ≤ p) :
    (∏ p ∈ s, p) ≤ (s.card + 1) * ∏ p ∈ s, (p - 1) := by
  revert valid
  refine Finset.strongInductionOn s ?_
  intro s ih valid
  by_cases empty : s = ∅
  · simp [empty]
  have occupied := Finset.nonempty_iff_ne_empty.mpr empty
  let peak := s.max' occupied
  have member : peak ∈ s := Finset.max'_mem s occupied
  let rest := s.erase peak
  have prior : (∏ p ∈ rest, p) ≤ (rest.card + 1) * ∏ p ∈ rest, (p - 1) :=
    ih rest (Finset.erase_ssubset member)
      (fun p mem => valid p (Finset.mem_of_mem_erase mem))
  have width : rest.card + 1 = s.card := by
    change (s.erase peak).card + 1 = s.card
    rw [Finset.card_erase_of_mem member]
    have positive := Finset.card_pos.mpr occupied
    omega
  have fit : s ⊆ Finset.Icc 2 peak := by
    intro p inside
    exact Finset.mem_Icc.mpr ⟨valid p inside, Finset.le_max' s p inside⟩
  have widthBound := Finset.card_le_card fit
  rw [Nat.card_Icc] at widthBound
  have peakBound : s.card ≤ peak - 1 := by omega
  have two := valid peak member
  have ratio : s.card * peak ≤ (s.card + 1) * (peak - 1) := by
    calc
      _ = s.card * ((peak - 1) + 1) := congrArg (s.card * ·) (by omega)
      _ = s.card * (peak - 1) + s.card := by rw [Nat.mul_add, Nat.mul_one]
      _ ≤ s.card * (peak - 1) + (peak - 1) := Nat.add_le_add_left peakBound _
      _ = _ := by rw [Nat.add_mul, Nat.one_mul]
  calc
    _ = (∏ p ∈ rest, p) * peak := (Finset.prod_erase_mul s (fun p => p) member).symm
    _ ≤ ((rest.card + 1) * ∏ p ∈ rest, (p - 1)) * peak := Nat.mul_le_mul_right _ prior
    _ = (∏ p ∈ rest, (p - 1)) * (s.card * peak) := by
      rw [width, Nat.mul_comm s.card, Nat.mul_assoc]
    _ ≤ (∏ p ∈ rest, (p - 1)) * ((s.card + 1) * (peak - 1)) := Nat.mul_le_mul_left _ ratio
    _ = (s.card + 1) * ((∏ p ∈ rest, (p - 1)) * (peak - 1)) := Nat.mul_left_comm ..
    _ = _ := by
      change (s.card + 1) * ((∏ p ∈ s.erase peak, (p - 1)) * (peak - 1)) = _
      rw [Finset.prod_erase_mul s (fun p => p - 1) member]

theorem totient_support_bound (period : Nat) :
    period ≤ (period.primeFactors.card + 1) * period.totient := by
  let product := ∏ p ∈ period.primeFactors, (p - 1)
  have two : ∀ p ∈ period.primeFactors, 2 ≤ p :=
    fun _ member => (Nat.prime_of_mem_primeFactors member).two_le
  have positive : 0 < product := Finset.prod_pos (fun p member => Nat.sub_pos_of_lt (two p member))
  apply le_of_mul_le_mul_right _ positive
  calc
    _ = period.totient * ∏ p ∈ period.primeFactors, p :=
      (Nat.totient_mul_prod_primeFactors period).symm
    _ ≤ period.totient * ((period.primeFactors.card + 1) * product) :=
      Nat.mul_le_mul_left _ (prod_le_card_mul_predecessors period.primeFactors two)
    _ = _ := by
      rw [Nat.mul_left_comm period.totient, ← Nat.mul_assoc]

theorem prime_factor_count_le_log (period : Nat) (positive : 0 < period) :
    period.primeFactors.card ≤ Nat.log 2 period := by
  apply Nat.le_log_of_pow_le (by decide : 1 < (2 : Nat))
  calc
    _ = ∏ _ ∈ period.primeFactors, (2 : Nat) := (Finset.prod_const _).symm
    _ ≤ ∏ p ∈ period.primeFactors, p :=
      Finset.prod_le_prod (fun _ member => (Nat.prime_of_mem_primeFactors member).two_le)
    _ ≤ period := Nat.le_of_dvd positive (Nat.prod_primeFactors_dvd period)

theorem totient_log_bound (period : Nat) (positive : 0 < period) :
    period ≤ (Nat.log 2 period + 1) * period.totient :=
  (totient_support_bound period).trans
    (Nat.mul_le_mul_right _ (Nat.succ_le_succ (prime_factor_count_le_log period positive)))

/-- A factor for sampling from the full group and a factor for sampling
within the unique subgroup of the indicated order. -/
def drawBudget (period order bits : Nat) : Nat :=
  (period / order) * (Nat.log 2 order + 1) * bits

private theorem power_bound_from_density (period hit allowance bits : Nat)
    (positive : 0 < hit) (count : hit ≤ period) (covers : period ≤ allowance * hit) :
    (2 : Nat) ^ bits * (period - hit) ^ (allowance * bits) ≤ period ^ (allowance * bits) := by
  let miss := period - hit
  have progress : miss < period := by dsimp [miss]; omega
  have below : miss < allowance * hit := progress.trans_le covers
  have halving : FiniteRationalProgress.halvingSteps period miss ≤ allowance := by
    unfold FiniteRationalProgress.halvingSteps
    rw [show period - miss = hit by exact Nat.sub_sub_self count]
    exact Nat.succ_le_of_lt ((Nat.div_lt_iff_lt_mul positive).mpr below)
  let needed := FiniteRationalProgress.blockSteps period miss bits
  let draws := allowance * bits
  have enough : needed ≤ draws := Nat.mul_le_mul_right _ halving
  have base := FiniteRationalProgress.block_power_bound period miss bits progress
  have tail : miss ^ (draws - needed) ≤ period ^ (draws - needed) :=
    Nat.pow_le_pow_left progress.le _
  have sum : needed + (draws - needed) = draws := Nat.add_sub_of_le enough
  change (2 : Nat) ^ bits * miss ^ draws ≤ period ^ draws
  calc
    _ = ((2 : Nat) ^ bits * miss ^ needed) * miss ^ (draws - needed) := by
      rw [Nat.mul_assoc, ← Nat.pow_add, sum]
    _ ≤ period ^ needed * period ^ (draws - needed) := Nat.mul_le_mul base tail
    _ = _ := by rw [← Nat.pow_add, sum]

theorem divisor_order_power_bound (period order bits : Nat) (periodPositive : 0 < period)
    (orderPositive : 0 < order) (divides : order ∣ period) :
    (2 : Nat) ^ bits * (period - order.totient) ^ drawBudget period order bits ≤
      period ^ drawBudget period order bits := by
  have hits := Nat.totient_pos.mpr orderPositive
  have count := (Nat.totient_le order).trans (Nat.le_of_dvd periodPositive divides)
  let multiplier := period / order * (Nat.log 2 order + 1)
  have cover : period ≤ multiplier * order.totient := by
    calc
      _ = period / order * order := (Nat.div_mul_cancel divides).symm
      _ ≤ period / order * ((Nat.log 2 order + 1) * order.totient) :=
        Nat.mul_le_mul_left _ (totient_log_bound order orderPositive)
      _ = _ := (Nat.mul_assoc ..).symm
  exact power_bound_from_density period order.totient multiplier bits hits count cover

private noncomputable def powerEquiv {G : Type*} [Group G] [Fintype G] (g : G)
    (whole : orderOf g = Fintype.card G) : Fin (Fintype.card G) ≃ G := by
  apply Equiv.ofBijective (fun i : Fin (Fintype.card G) => g ^ i.val)
  apply (Fintype.bijective_iff_injective_and_card _).mpr
  refine ⟨?_, Fintype.card_fin _⟩
  intro i j same
  have residues := pow_eq_pow_iff_modEq.mp same
  rw [whole] at residues
  apply Fin.ext
  simpa only [Nat.ModEq, Nat.mod_eq_of_lt i.isLt, Nat.mod_eq_of_lt j.isLt] using residues

theorem cyclic_exact_order_card {G : Type*} [Group G] [Fintype G] [IsCyclic G] (order : Nat) :
    Nat.card {point : G // orderOf point = order} =
      if 0 < order ∧ order ∣ Fintype.card G then order.totient else 0 := by
  obtain ⟨g, exactOrder⟩ := IsCyclic.exists_ofOrder_eq_natCard (α := G)
  have whole : orderOf g = Fintype.card G := exactOrder.trans Nat.card_eq_fintype_card
  let equivalence := powerEquiv g whole
  let restricted :
      {index : Fin (Fintype.card G) // CyclicExactOrderIndices.indexOrder (Fintype.card G) index.val = order}
        ≃ {point : G // orderOf point = order} :=
    Equiv.subtypeEquiv equivalence (fun index => by
      change CyclicExactOrderIndices.indexOrder (Fintype.card G) index.val = order ↔
        orderOf (g ^ index.val) = order
      rw [orderOf_pow, whole, CyclicExactOrderIndices.indexOrder])
  exact (Nat.card_congr restricted.symm).trans
    (CyclicExactOrderIndices.exact_order_card (Fintype.card G) order Fintype.card_pos)

theorem cyclic_order_exists {G : Type*} [Group G] [Fintype G] [IsCyclic G]
    (order : Nat) (positive : 0 < order) (divides : order ∣ Fintype.card G) :
    ∃ point : G, orderOf point = order := by
  have count := cyclic_exact_order_card (G := G) order
  rw [ite_eq_left ⟨positive, divides⟩, Nat.card_eq_fintype_card] at count
  have many : 0 < Fintype.card {point : G // orderOf point = order} :=
    count.symm ▸ Nat.totient_pos.mpr positive
  obtain ⟨point⟩ := Fintype.card_pos_iff.mp many
  exact ⟨point.val, point.property⟩

theorem cyclic_miss_tuple_card {G : Type*} [Group G] [Fintype G] [IsCyclic G] (order draws : Nat) :
    Nat.card (Fin draws → {point : G // orderOf point ≠ order}) =
      (Fintype.card G - (if 0 < order ∧ order ∣ Fintype.card G then order.totient else 0)) ^ draws := by
  rw [Nat.card_eq_fintype_card, Fintype.card_fun, Fintype.card_fin,
    Fintype.card_subtype_compl (fun point : G => orderOf point = order),
    ← (Nat.card_eq_fintype_card (α := {point : G // orderOf point = order})), cyclic_exact_order_card order]

theorem cyclic_draw_bound {G : Type*} [Group G] [Fintype G] [IsCyclic G] (order bits : Nat)
    (positive : 0 < order) (divides : order ∣ Fintype.card G) :
    let draws := drawBudget (Fintype.card G) order bits
    (2 : Nat) ^ bits * Nat.card (Fin draws → {point : G // orderOf point ≠ order}) ≤
      Nat.card (Fin draws → G) := by
  let draws := drawBudget (Fintype.card G) order bits
  change (2 : Nat) ^ bits * Nat.card (Fin draws → {point : G // orderOf point ≠ order}) ≤
      Nat.card (Fin draws → G)
  rw [cyclic_miss_tuple_card, ite_eq_left ⟨positive, divides⟩,
    Nat.card_eq_fintype_card, Fintype.card_fun, Fintype.card_fin]
  exact divisor_order_power_bound (Fintype.card G) order bits Fintype.card_pos positive divides

private theorem prime_field_size (prime : Nat) [Fact prime.Prime] :
    Fintype.card (ZMod prime)ˣ = prime - 1 := by
  rw [ZMod.card_units_eq_totient, Nat.totient_prime (Fact.out : prime.Prime)]

theorem prime_field_order_exists (prime : Nat) [Fact prime.Prime] (order : Nat)
    (positive : 0 < order) (divides : order ∣ prime - 1) :
    ∃ point : (ZMod prime)ˣ, orderOf point = order :=
  cyclic_order_exists order positive (by simpa only [prime_field_size prime] using divides)

theorem prime_field_draw_bound (prime : Nat) [Fact prime.Prime] (order bits : Nat)
    (positive : 0 < order) (divides : order ∣ prime - 1) :
    let draws := drawBudget (prime - 1) order bits
    (2 : Nat) ^ bits * Nat.card (Fin draws → {point : (ZMod prime)ˣ // orderOf point ≠ order}) ≤
      Nat.card (Fin draws → (ZMod prime)ˣ) := by
  have accepted : order ∣ Fintype.card (ZMod prime)ˣ := by
    simpa only [prime_field_size prime] using divides
  simpa only [prime_field_size prime] using cyclic_draw_bound (G := (ZMod prime)ˣ) order bits positive accepted

end Cryptopals.CyclicOrderDrawBudget
