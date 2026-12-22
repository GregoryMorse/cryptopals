import Mathlib.Algebra.Field.ZMod
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.Module.LinearMap.Basic

set_option autoImplicit false
set_option Elab.async false

/-! Finite counts for rank deficiency under conditional halving.
All observations and rows are functions of one finite seed, so the
successive rows need not be independent. -/
namespace Cryptopals.AdaptiveLinearRankBudget

open scoped BigOperators

variable {Ω H K V : Type*}

noncomputable def fiberSeeds (seeds : Finset Ω) (observe : Ω → H) (history : H) : Finset Ω := by
  classical
  exact seeds.filter (fun seed => observe seed = history)

theorem count_by_history [Fintype H] (seeds : Finset Ω) (observe : Ω → H) :
    (∑ h : H, (fiberSeeds seeds observe h).card) = seeds.card := by
  classical
  simpa [fiberSeeds] using Finset.sum_card_fiberwise_eq_card_filter seeds Finset.univ observe

theorem halving_from_histories [Fintype H] (prior next : Finset Ω) (observe : Ω → H)
    (halves : ∀ h, 2 * (fiberSeeds next observe h).card ≤ (fiberSeeds prior observe h).card) :
    2 * next.card ≤ prior.card := by
  rw [← count_by_history next observe, ← count_by_history prior observe, Finset.mul_sum]
  exact Finset.sum_le_sum (fun h _ => halves h)

theorem exact_half_of_involution (prior : Finset Ω) (test : Ω → Prop) [DecidablePred test]
    (exchange : Ω → Ω) (involutive : Function.Involutive exchange)
    (preserves : ∀ seed ∈ prior, exchange seed ∈ prior)
    (flips : ∀ seed ∈ prior, test (exchange seed) ↔ ¬ test seed) :
    2 * (prior.filter test).card = prior.card := by
  classical
  let kept := prior.filter test
  let missed := prior.filter (fun seed => ¬ test seed)
  have same : kept.card = missed.card := by
    refine Finset.card_nbij' exchange exchange ?_ ?_ (fun seed _ => involutive seed)
      (fun seed _ => involutive seed)
    · intro seed h
      obtain ⟨member, passed⟩ := Finset.mem_filter.mp h
      exact Finset.mem_filter.mpr ⟨preserves seed member, fun pass => (flips seed member).mp pass passed⟩
    · intro seed h
      obtain ⟨member, failed⟩ := Finset.mem_filter.mp h
      exact Finset.mem_filter.mpr ⟨preserves seed member, (flips seed member).mpr failed⟩
  have disjoint : Disjoint kept missed := Finset.disjoint_left.mpr (fun _ h k =>
    (Finset.mem_filter.mp k).2 (Finset.mem_filter.mp h).2)
  have cover : kept ∪ missed = prior := by
    ext seed
    simp only [kept, missed, Finset.mem_union, Finset.mem_filter]
    tauto
  have count : prior.card = kept.card + missed.card := by
    rw [← cover, Finset.card_union_of_disjoint disjoint]
  change 2 * kept.card = prior.card
  omega

section Linear

variable [Semiring K] [AddCommGroup V] [Module K V]

def Survives (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) (seed : Ω) (vector : V) : Prop :=
  ∀ i < steps, rows i seed vector = 0

theorem survives_succ_iff (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) (seed : Ω) (vector : V) :
    Survives rows (steps + 1) seed vector ↔ Survives rows steps seed vector ∧ rows steps seed vector = 0 := by
  constructor
  · intro current
    exact ⟨fun i within => current i (by omega), current steps (by omega)⟩
  · rintro ⟨prior, last⟩ i within
    rcases Nat.lt_or_eq_of_le (Nat.le_of_lt_succ within) with earlier | same
    · exact prior i earlier
    · simpa only [same] using last

def evaluation (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) (seed : Ω) : V →ₗ[K] (Fin steps → K) where
  toFun vector i := rows i.val seed vector
  map_add' left right := by funext i; exact map_add _ _ _
  map_smul' scalar vector := by funext i; exact map_smul _ _ _

def RankDeficient (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) (seed : Ω) : Prop :=
  ∃ vector : V, vector ≠ 0 ∧ Survives rows steps seed vector

theorem rank_deficient_iff_not_injective (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) (seed : Ω) :
    RankDeficient rows steps seed ↔ ¬ Function.Injective (evaluation rows steps seed) := by
  classical
  rw [LinearMap.injective_iff_map_eq_zero]
  push_neg
  constructor
  · rintro ⟨vector, nonzero, kept⟩
    exact ⟨vector, funext (fun i => kept i.val i.isLt), nonzero⟩
  · rintro ⟨vector, zero, nonzero⟩
    exact ⟨vector, nonzero, fun i within => congrFun zero ⟨i, within⟩⟩

variable [Fintype Ω]

noncomputable def survivingSeeds (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) (vector : V) : Finset Ω := by
  classical
  exact Finset.univ.filter (fun seed => Survives rows steps seed vector)

noncomputable def deficientSeeds (rows : Nat → Ω → V →ₗ[K] K) (steps : Nat) : Finset Ω := by
  classical
  exact Finset.univ.filter (RankDeficient rows steps)

def Halving (rows : Nat → Ω → V →ₗ[K] K) (observe : Nat → Ω → H) (steps : Nat) (vector : V) : Prop :=
  ∀ i < steps, ∀ h, 2 * (fiberSeeds (survivingSeeds rows (i + 1) vector) (observe i) h).card ≤
    (fiberSeeds (survivingSeeds rows i vector) (observe i) h).card

theorem halving_of_involutions (rows : Nat → Ω → V →ₗ[K] K) (observe : Nat → Ω → H)
    (steps : Nat) (vector : V)
    (paired : ∀ i < steps, ∀ h, let prior := fiberSeeds (survivingSeeds rows i vector) (observe i) h
      ∃ exchange : Ω → Ω, Function.Involutive exchange ∧
        (∀ seed ∈ prior, exchange seed ∈ prior) ∧
        (∀ seed ∈ prior, rows i (exchange seed) vector = 0 ↔ rows i seed vector ≠ 0)) :
    Halving rows observe steps vector := by
  classical
  intro i within h
  obtain ⟨exchange, involutive, preserves, flips⟩ := paired i within h
  have exactNext : fiberSeeds (survivingSeeds rows (i + 1) vector) (observe i) h =
      (fiberSeeds (survivingSeeds rows i vector) (observe i) h).filter (fun seed => rows i seed vector = 0) := by
    ext seed
    simp only [fiberSeeds, survivingSeeds, Finset.mem_filter, Finset.mem_univ, true_and, survives_succ_iff]
    tauto
  rw [exactNext, exact_half_of_involution _ _ exchange involutive preserves flips]

theorem witness_count_bound [Fintype H] (rows : Nat → Ω → V →ₗ[K] K) (observe : Nat → Ω → H)
    (steps : Nat) (vector : V) (half : Halving rows observe steps vector) :
    2 ^ steps * (survivingSeeds rows steps vector).card ≤ Fintype.card Ω := by
  classical
  induction steps with
  | zero => simp [survivingSeeds, Survives]
  | succ steps ih =>
      have prior := ih (fun i within => half i (by omega))
      have next := halving_from_histories _ _ (observe steps) (half steps (by omega))
      rw [pow_succ, Nat.mul_assoc]
      exact (Nat.mul_le_mul_left _ next).trans prior

theorem deficiency_count_bound [Fintype H] [Fintype V] (rows : Nat → Ω → V →ₗ[K] K)
    (observe : Nat → Ω → H) (steps : Nat) (half : ∀ vector ≠ 0, Halving rows observe steps vector) :
    2 ^ steps * (deficientSeeds rows steps).card ≤ (Fintype.card V - 1) * Fintype.card Ω := by
  classical
  let candidates := (Finset.univ : Finset V).erase 0
  have cover : deficientSeeds rows steps = candidates.biUnion (survivingSeeds rows steps) := by
    ext seed
    simp only [deficientSeeds, survivingSeeds, Finset.mem_filter, Finset.mem_univ, true_and,
      RankDeficient, candidates, Finset.mem_biUnion, Finset.mem_erase, and_true]
  calc
    _ ≤ 2 ^ steps * ∑ v ∈ candidates, (survivingSeeds rows steps v).card := by
      rw [cover]
      exact Nat.mul_le_mul_left _ Finset.card_biUnion_le
    _ = ∑ v ∈ candidates, 2 ^ steps * (survivingSeeds rows steps v).card := by rw [Finset.mul_sum]
    _ ≤ ∑ _ ∈ candidates, Fintype.card Ω := by
      refine Finset.sum_le_sum (fun v member => witness_count_bound rows observe steps v (half v ?_))
      exact Finset.ne_of_mem_erase member
    _ = _ := by simp [candidates]

end Linear

theorem binary_deficiency_below_power [Fintype Ω] [Nonempty Ω] [Fintype H]
    {n steps bits : Nat} (rows : Nat → Ω → (Fin n → ZMod 2) →ₗ[ZMod 2] ZMod 2)
    (observe : Nat → Ω → H) (enough : n + bits ≤ steps)
    (half : ∀ vector ≠ 0, Halving rows observe steps vector) :
    2 ^ bits * (deficientSeeds rows steps).card < Fintype.card Ω := by
  have counted := deficiency_count_bound rows observe steps half
  have space : Fintype.card (Fin n → ZMod 2) = 2 ^ n := by simp [Fintype.card_fun, ZMod.card]
  rw [space] at counted
  have exponent : 2 ^ (n + bits) ≤ 2 ^ steps := Nat.pow_le_pow_right (by decide) enough
  have rhs : (2 ^ n - 1) * Fintype.card Ω < 2 ^ n * Fintype.card Ω := by
    apply Nat.mul_lt_mul_of_pos_right _ Fintype.card_pos
    exact Nat.sub_lt (by positivity) (by decide)
  have scaled : 2 ^ n * (2 ^ bits * (deficientSeeds rows steps).card) < 2 ^ n * Fintype.card Ω := by
    rw [← Nat.mul_assoc, ← pow_add]
    exact ((Nat.mul_le_mul_right _ exponent).trans counted).trans_lt rhs
  exact lt_of_not_ge fun reverse => (not_lt_of_ge (Nat.mul_le_mul_left _ reverse)) scaled

end Cryptopals.AdaptiveLinearRankBudget
