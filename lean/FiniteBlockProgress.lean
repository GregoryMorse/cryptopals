import FiniteRunBounds
import FinitePrefixProductBudget

set_option autoImplicit false

/-! Bounds for a nonincreasing natural-valued quantity sampled at equally
spaced times. All probabilistic premises are finite counting inequalities. -/
namespace Cryptopals.FiniteBlockProgress

open FiniteRunBounds (strict_descent_bound)
open FiniteStoppedWindow FinitePrefixBudget FinitePrefixProductBudget
open scoped BigOperators

variable {Ω α : Type*} {total : Nat}

def BlockStalls (rank : Ω → Nat → Nat) (width index : Nat) (sample : Ω) : Prop :=
  0 < rank sample (index * width) ∧ rank sample (index * width + width) = rank sample (index * width)

theorem positive_terminal_has_stall (rank : Nat → Nat) (blocks width : Nat)
    (initial : rank 0 ≤ blocks) (nonincreasing : Antitone rank)
    (positive : 0 < rank (blocks * width)) :
    ∃ index : Fin blocks, 0 < rank (index.val * width) ∧
      rank (index.val * width + width) = rank (index.val * width) := by
  by_contra noStall
  have strict : ∀ i < blocks, Finset.range (rank ((i + 1) * width)) ⊂ Finset.range (rank (i * width)) := by
    intro i within
    have below := nonincreasing (Nat.mul_le_mul_right width (Nat.le_succ i))
    have different : rank ((i + 1) * width) ≠ rank (i * width) := by
      intro same
      apply noStall
      have active := positive.trans_le (nonincreasing (Nat.mul_le_mul_right width within.le))
      exact ⟨⟨i, within⟩, active, by simpa only [Nat.succ_mul] using same⟩
    apply Finset.ssubset_iff_subset_ne.mpr
    exact ⟨Finset.range_mono below, fun same =>
      different (by simpa only [Finset.card_range] using congrArg Finset.card same)⟩
  have decrease := strict_descent_bound (fun i => Finset.range (rank (i * width))) blocks strict
  simp only [Finset.card_range, Nat.zero_mul] at decrease
  omega

theorem terminal_budget [Finite Ω] (rank : Ω → Nat → Nat) (blocks width scale : Nat)
    (budget : Fin blocks → Nat) (initial : ∀ sample, rank sample 0 ≤ blocks)
    (nonincreasing : ∀ sample, Antitone (rank sample))
    (blockBound : ∀ index : Fin blocks,
      scale * count (BlockStalls rank width index.val) ≤ budget index * Nat.card Ω) :
    scale * count (fun sample => 0 < rank sample (blocks * width)) ≤
      (∑ index, budget index) * Nat.card Ω := by
  let contained (sample : {sample // 0 < rank sample (blocks * width)}) :
      {sample // ∃ index : Fin blocks, BlockStalls rank width index.val sample} :=
    ⟨sample.val, positive_terminal_has_stall (rank sample.val) blocks width
      (initial sample.val) (nonincreasing sample.val) sample.property⟩
  have injective : Function.Injective contained := by
    intro first second equal
    have values := congrArg
      (fun sample : {sample // ∃ index : Fin blocks, BlockStalls rank width index.val sample} => sample.val) equal
    exact Subtype.ext values
  have inclusion := Nat.card_le_card_of_injective contained injective
  calc
    _ ≤ scale * count (fun sample => ∃ index : Fin blocks, BlockStalls rank width index.val sample) :=
      Nat.mul_le_mul_left _ inclusion
    _ ≤ scale * ∑ index : Fin blocks, count (BlockStalls rank width index.val) :=
      Nat.mul_le_mul_left _ (union_count_le fun index : Fin blocks => BlockStalls rank width index.val)
    _ = ∑ index : Fin blocks, scale * count (BlockStalls rank width index.val) := Finset.mul_sum ..
    _ ≤ ∑ index : Fin blocks, budget index * Nat.card Ω := Finset.sum_le_sum fun index _ => blockBound index
    _ = _ := (Finset.sum_mul ..).symm

theorem terminal_power_bound [Finite Ω] (rank : Ω → Nat → Nat) (blocks width blockBits targetBits : Nat)
    (initial : ∀ sample, rank sample 0 ≤ blocks) (nonincreasing : ∀ sample, Antitone (rank sample))
    (blockBound : ∀ index : Fin blocks,
      (2 : Nat) ^ blockBits * count (BlockStalls rank width index.val) ≤ Nat.card Ω)
    (allocated : (2 : Nat) ^ targetBits * blocks ≤ 2 ^ blockBits) :
    (2 : Nat) ^ targetBits * count (fun sample => 0 < rank sample (blocks * width)) ≤ Nat.card Ω := by
  let scale : Nat := 2 ^ blockBits
  have scalePositive : 0 < scale := pow_pos (by decide : 0 < (2 : Nat)) _
  have whole : scale * count (fun sample => 0 < rank sample (blocks * width)) ≤ blocks * Nat.card Ω := by
    simpa using terminal_budget rank blocks width scale (fun _ => 1) initial nonincreasing
      (fun index => by simpa only [one_mul] using blockBound index)
  apply le_of_mul_le_mul_right _ scalePositive
  calc
    _ = 2 ^ targetBits * (scale * count (fun sample => 0 < rank sample (blocks * width))) := by ac_rfl
    _ ≤ 2 ^ targetBits * (blocks * Nat.card Ω) := Nat.mul_le_mul_left _ whole
    _ = (2 ^ targetBits * blocks) * Nat.card Ω := (Nat.mul_assoc ..).symm
    _ ≤ scale * Nat.card Ω := Nat.mul_le_mul_right _ allocated
    _ = _ := Nat.mul_comm ..

theorem prefix_terminal_power_bound [Finite α] [Nonempty α]
    (rank : Words α total → Nat → Nat) (blocks width stepBits targetBits : Nat)
    {States : Fin blocks → Nat → Type*} [∀ index step, Fintype (States index step)]
    (rules : (index : Fin blocks) → (step : Nat) → Rule α total (States index step))
    (history : (index : Fin blocks) → (step : Nat) → States index step → Prop)
    (test : (index : Fin blocks) → (step : Nat) → (state : States index step) →
      Words α ((rules index step).width state) → Prop)
    (initial : ∀ sample, rank sample 0 ≤ blocks) (nonincreasing : ∀ sample, Antitone (rank sample))
    (historyMeaning : ∀ index step, step ≤ width → ∀ sample,
      history index step ((rules index step).read sample) ↔
        0 < rank sample (index.val * width) ∧
          rank sample (index.val * width + step) = rank sample (index.val * width))
    (testMeaning : ∀ index step, step < width → ∀ sample,
      history index step ((rules index step).read sample) →
        ((rules index step).event (test index step) sample ↔
          rank sample (index.val * width + (step + 1)) = rank sample (index.val * width + step)))
    (localBound : ∀ index step, step < width → ∀ state, history index step state →
      (2 : Nat) ^ stepBits * count (test index step state) ≤ Nat.card α ^ (rules index step).width state)
    (allocated : (2 : Nat) ^ targetBits * blocks ≤ 2 ^ (stepBits * width)) :
    (2 : Nat) ^ targetBits * count (fun sample => 0 < rank sample (blocks * width)) ≤ Nat.card (Words α total) := by
  refine terminal_power_bound rank blocks width (stepBits * width) targetBits initial nonincreasing ?_ allocated
  intro index
  have advance (step : Nat) (within : step < width) (sample : Words α total) :
      history index (step + 1) ((rules index (step + 1)).read sample) ↔
        history index step ((rules index step).read sample) ∧ (rules index step).event (test index step) sample := by
    have before : rank sample (index.val * width + step) ≤ rank sample (index.val * width) :=
      nonincreasing sample (Nat.le_add_right _ _)
    have after : rank sample (index.val * width + (step + 1)) ≤ rank sample (index.val * width + step) :=
      nonincreasing sample (Nat.add_le_add_left (Nat.le_succ step) _)
    have now := historyMeaning index step within.le sample
    have next := historyMeaning index (step + 1) within sample
    constructor
    · intro reached
      obtain ⟨active, unchanged⟩ := next.mp reached
      have previous := now.mpr ⟨active, by omega⟩
      exact ⟨previous, (testMeaning index step within sample previous).mpr (by omega)⟩
    · rintro ⟨previous, accepted⟩
      obtain ⟨active, unchanged⟩ := now.mp previous
      exact next.mpr ⟨active, ((testMeaning index step within sample previous).mp accepted).trans unchanged⟩
  have joint := prefix_streak_power_bound (rules index) (history index) (test index) stepBits width
    advance (localBound index)
  have finalHistory : count (fun sample => history index width ((rules index width).read sample)) =
      count (BlockStalls rank width index.val) :=
    Nat.card_congr (Equiv.subtypeEquivRight (historyMeaning index width (Nat.le_refl _)))
  rw [finalHistory] at joint
  exact joint.trans (Nat.card_le_card_of_injective (fun sample => sample.val) Subtype.val_injective)

end Cryptopals.FiniteBlockProgress
