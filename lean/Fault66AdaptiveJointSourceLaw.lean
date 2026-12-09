import Fault66FiniteProductMeasure
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! In a finite ideal source with one shared output function and independent
raw tables, fixing the previous table state and a reached event on the output
function leaves the next table uniform. This is the exact product-law step
needed before the curve-specific fresh-function bound can be mixed over
adaptive prior states. It makes no claim about deterministic SHA-256. -/
namespace Cryptopals.Fault66AdaptiveJointSourceLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FiniteProductMeasure

theorem fixed_prior_fiber_law
    {Past Table World : Type*}
    [Fintype Past] [Fintype Table] [Fintype World]
    [MeasurableSpace (Past × (Table × World))]
    [MeasurableSingletonClass (Past × (Table × World))]
    [MeasurableSpace (Table × World)]
    [MeasurableSingletonClass (Table × World)]
    (past : Past) (accepted : Finset Table) (reached : Finset World)
    (acceptedPositive : 0 < accepted.card)
    (reachedPositive : 0 < reached.card)
    (good : Finset (Table × World))
    (goodSubset : good ⊆ accepted.product reached) :
    let full : Finset (Past × (Table × World)) := Finset.univ
    let fiber := ({past} : Finset Past).product (accepted.product reached)
    let goodFiber := ({past} : Finset Past).product good
    (uniformOn (↑full : Set (Past × (Table × World)))).real
        (↑goodFiber : Set (Past × (Table × World))) =
      (uniformOn (↑full : Set (Past × (Table × World)))).real
        (↑fiber : Set (Past × (Table × World))) *
      (uniformOn (↑(accepted.product reached) : Set (Table × World))).real
        (↑good : Set (Table × World)) := by
  classical
  intro full fiber goodFiber
  have goodFull : goodFiber ⊆ full := Finset.subset_univ _
  have fiberFull : fiber ⊆ full := Finset.subset_univ _
  have goodCard : goodFiber.card = good.card := by
    simp [goodFiber]
  have fiberCard : fiber.card = accepted.card * reached.card := by
    simp [fiber]
  have fullPositive : 0 < full.card := by
    change 0 < Fintype.card (Past × (Table × World))
    rw [Fintype.card_prod, Fintype.card_prod]
    have pastPositive : 0 < Fintype.card Past := Fintype.card_pos_iff.mpr ⟨past⟩
    have tablePositive : 0 < Fintype.card Table :=
      lt_of_lt_of_le acceptedPositive (Finset.card_le_card (Finset.subset_univ accepted))
    have worldPositive : 0 < Fintype.card World :=
      lt_of_lt_of_le reachedPositive (Finset.card_le_card (Finset.subset_univ reached))
    exact Nat.mul_pos pastPositive (Nat.mul_pos tablePositive worldPositive)
  have basePositive : 0 < (accepted.product reached).card := by
    obtain ⟨table, tableMem⟩ := Finset.card_pos.mp acceptedPositive
    obtain ⟨world, worldMem⟩ := Finset.card_pos.mp reachedPositive
    exact Finset.card_pos.mpr
      ⟨(table, world), Finset.mem_product.mpr ⟨tableMem, worldMem⟩⟩
  rw [uniform_finset_subset full goodFiber goodFull,
    uniform_finset_subset full fiber fiberFull,
    uniform_finset_subset (accepted.product reached) good goodSubset,
    goodCard, fiberCard]
  have totalNonzero : (full.card : ℝ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt fullPositive)
  have baseNonzero : ((accepted.product reached).card : ℝ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt basePositive)
  have cardEq : (accepted.product reached).card =
      accepted.card * reached.card := Finset.card_product accepted reached
  rw [cardEq] at baseNonzero ⊢
  simp only [Nat.cast_mul] at baseNonzero ⊢
  field_simp

noncomputable def stateFibers {Past Table World : Type*}
    [Fintype Past] (fiber : Past → Finset (Table × World)) :
    Finset (Past × (Table × World)) := by
  classical
  exact Finset.univ.biUnion (fun past =>
    ({past} : Finset Past).product (fiber past))

theorem state_fibers_card {Past Table World : Type*}
    [Fintype Past] (fiber : Past → Finset (Table × World)) :
    (stateFibers fiber).card = ∑ past, (fiber past).card := by
  classical
  have pairwise : ((Finset.univ : Finset Past) : Set Past).PairwiseDisjoint
      (fun past => ({past} : Finset Past).product (fiber past)) := by
    intro first _ second _ different
    apply Finset.disjoint_left.mpr
    intro pair inFirst inSecond
    have firstEq : pair.1 = first :=
      Finset.mem_singleton.mp (Finset.mem_product.mp inFirst).1
    have secondEq : pair.1 = second :=
      Finset.mem_singleton.mp (Finset.mem_product.mp inSecond).1
    exact different (firstEq.symm.trans secondEq)
  change ((Finset.univ : Finset Past).biUnion (fun past =>
    ({past} : Finset Past).product (fiber past))).card = _
  rw [Finset.card_biUnion pairwise]
  apply Finset.sum_congr rfl
  intro past _
  simp

theorem state_fibers_mono {Past Table World : Type*}
    [Fintype Past] (first second : Past → Finset (Table × World))
    (included : ∀ past, first past ⊆ second past) :
    stateFibers first ⊆ stateFibers second := by
  classical
  intro pair membership
  unfold stateFibers at membership ⊢
  obtain ⟨past, _, inside⟩ := Finset.mem_biUnion.mp membership
  apply Finset.mem_biUnion.mpr
  refine ⟨past, Finset.mem_univ _, ?_⟩
  exact Finset.product_subset_product (Finset.Subset.rfl)
    (included past) inside

theorem adaptive_state_mixture_lower
    {Past Table World : Type*}
    [Fintype Past] [Fintype Table] [Fintype World]
    [MeasurableSpace (Past × (Table × World))]
    [MeasurableSingletonClass (Past × (Table × World))]
    (accepted : Finset Table) (reached : Past → Finset World)
    (good : Past → Finset (Table × World))
    (goodSubset : ∀ past, good past ⊆ accepted.product (reached past))
    (localBound : ∀ past,
      accepted.card * (reached past).card ≤ 4097 * (good past).card)
    (basePositive : 0 < (stateFibers
      (fun past => accepted.product (reached past))).card) :
    let base := stateFibers (fun past => accepted.product (reached past))
    let successes := stateFibers good
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑base : Set (Past × (Table × World)))).real
        (↑successes : Set (Past × (Table × World))) := by
  classical
  intro base successes
  have included : successes ⊆ base := by
    intro pair membership
    change pair ∈ (Finset.univ : Finset Past).biUnion
      (fun past => ({past} : Finset Past).product (good past)) at membership
    obtain ⟨past, _, inside⟩ := Finset.mem_biUnion.mp membership
    change pair ∈ (Finset.univ : Finset Past).biUnion
      (fun past => ({past} : Finset Past).product
        (accepted.product (reached past)))
    apply Finset.mem_biUnion.mpr
    refine ⟨past, Finset.mem_univ _, ?_⟩
    exact Finset.product_subset_product (Finset.Subset.rfl)
      (goodSubset past) inside
  have baseCard : base.card =
      ∑ past, accepted.card * (reached past).card := by
    rw [state_fibers_card]
    apply Finset.sum_congr rfl
    intro past _
    exact Finset.card_product _ _
  have goodCard : successes.card = ∑ past, (good past).card :=
    state_fibers_card good
  have bound : base.card ≤ 4097 * successes.card := by
    rw [baseCard, goodCard, Finset.mul_sum]
    exact Finset.sum_le_sum (fun past _ => localBound past)
  have realBound : (base.card : ℝ) ≤ 4097 * (successes.card : ℝ) := by
    exact_mod_cast bound
  have realPositive : (0 : ℝ) < base.card := by
    exact_mod_cast basePositive
  rw [uniform_finset_subset base successes included]
  apply (div_le_div_iff₀ (by norm_num : (0 : ℝ) < 4097)
    realPositive).2
  nlinarith

end Cryptopals.Fault66AdaptiveJointSourceLaw
