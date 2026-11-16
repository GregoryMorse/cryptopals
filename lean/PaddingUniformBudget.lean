import PaddingSeparationCount
import CollisionUniformCounting
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingUniformBudget
open PaddingIntervals PaddingSeparationCount

def separationBlock : Nat := 4 * 256 ^ 2

def recoveryTrials (population : Nat) : Nat := separationBlock * (129 + population.size)

def samplerAttempts (trials : Nat) : Nat := 129 + trials.size

noncomputable def goodQueries (message rival b : Int) (population : Nat) : Finset (Fin population) := by
  classical
  exact Finset.univ.filter (fun value =>
    PrefixAccepted (message * ((value.val : Int) + 1)) (population : Int) b ∧
      ¬PrefixAccepted (rival * ((value.val : Int) + 1)) (population : Int) b)

theorem good_queries_count (message rival b : Int) (population : Nat) :
    (goodQueries message rival b population).card =
      (separatingQueries message rival (population : Int) b).length := by
  classical
  let encode := fun value : Fin population => (value.val : Int) + 1
  have injective : Function.Injective encode := by
    intro first second same
    apply Fin.ext
    dsimp only [encode] at same
    omega
  have same : (goodQueries message rival b population).image encode =
      (separatingQueries message rival (population : Int) b).toFinset := by
    ext multiplier
    constructor
    · intro member
      obtain ⟨value, valueMember, same⟩ := Finset.mem_image.mp member
      subst multiplier
      have accepted := (Finset.mem_filter.mp valueMember).2
      apply List.mem_toFinset.mpr
      apply List.mem_filter.mpr
      refine ⟨?_, ?_⟩
      · apply (PaddingOracleHostRefine.intRange_mem _ _ _).mpr
        dsimp only [encode]
        exact ⟨by omega, by have below := value.isLt; omega⟩
      · simpa only [encode, decide_eq_true_eq] using accepted
    · intro member
      have properties := List.mem_filter.mp (List.mem_toFinset.mp member)
      have range := (PaddingOracleHostRefine.intRange_mem _ _ _).mp properties.1
      let value : Fin population := ⟨(multiplier - 1).toNat, by omega⟩
      have decoded : encode value = multiplier := by dsimp only [encode, value]; omega
      apply Finset.mem_image.mpr
      refine ⟨value, ?_, decoded⟩
      apply Finset.mem_filter.mpr
      refine ⟨Finset.mem_univ _, ?_⟩
      have accepted := of_decide_eq_true properties.2
      simpa only [← decoded, encode] using accepted
  have nodup : (separatingQueries message rival (population : Int) b).Nodup :=
    (int_range_nodup _ _).filter _
  calc
    _ = ((goodQueries message rival b population).image encode).card :=
      (Finset.card_image_of_injective _ injective).symm
    _ = _ := by rw [same, List.toFinset_card_of_nodup nodup]

theorem good_queries_covered (message rival inverse b : Int) (population : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int)) (different : message ≠ rival)
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    population ≤ separationBlock * (goodQueries message rival b population).card := by
  rw [good_queries_count]
  exact byte_width_separation_block message rival inverse (population : Int) b largeB even wide byteWidth
    canonicalMessage canonicalRival different inverseLaw

/-- The exact IID uniform finite-space avoidance count has a 129-bit union
    allocation over all canonical rivals. No empirical bias premise occurs. -/
theorem recovery_count_budget (message rival inverse b : Int) (population : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int)) (different : message ≠ rival)
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    population * Fintype.card {draw : Fin (recoveryTrials population) → Fin population //
      ∀ index, draw index ∉ goodQueries message rival b population} * 2 ^ 129 ≤
        population ^ recoveryTrials population := by
  classical
  rw [CollisionUniformCounting.avoidance_count]
  have covered := good_queries_covered message rival inverse b population largeB even wide byteWidth
    canonicalMessage canonicalRival different inverseLaw
  have within := Finset.card_le_univ (s := goodQueries message rival b population)
  simp only [Fintype.card_fin] at within
  have half := CollisionProbabilityBudget.good_choice_block_halves population
    (goodQueries message rival b population).card separationBlock within (by decide) covered
  exact CollisionProbabilityBudget.block_union_budget population
    (goodQueries message rival b population).card separationBlock population 129 population.size half
    (Nat.le_of_lt (Nat.lt_size_self population))

/-- A k-bit source block with n <= 2^k <= 2n rejects at most half its words.
    The displayed M bounds every requested bounded sampler, not only a
    sampler that happened to accept. -/
theorem sampler_count_budget (population wordSpace trials : Nat)
    (within : population ≤ wordSpace) (half : wordSpace ≤ 2 * population) :
    trials * (wordSpace - population) ^ samplerAttempts trials * 2 ^ 129 ≤
      wordSpace ^ samplerAttempts trials := by
  exact CollisionProbabilityBudget.power_rate_union_budget wordSpace (wordSpace - population) 1
    (samplerAttempts trials) trials 129 trials.size (by omega) (by simp [samplerAttempts])
    (Nat.le_of_lt (Nat.lt_size_self trials))

set_option maxRecDepth 10000 in
theorem fallback_query_caps :
    recoveryTrials (2 ^ 256 - 1) = 100925440 ∧
      recoveryTrials (2 ^ 768 - 1) = 235143168 := by
  decide

noncomputable def survivingRivalEvent (message b : Int) (population : Nat) :
    Finset (Fin (recoveryTrials population) → Fin population) := by
  classical
  exact Finset.univ.filter (fun draw => ∃ rival : Fin population,
    (rival.val : Int) ≠ message ∧ ∀ index, draw index ∉ goodQueries message (rival.val : Int) b population)

/-- Union of all rival-survival events on the actual finite uniform source
    space. No guessed successful rival, empirical law or per-rival omission. -/
theorem all_rivals_count_budget (message inverse b : Int) (population : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    (survivingRivalEvent message b population).card * 2 ^ 129 ≤
      population ^ recoveryTrials population := by
  classical
  let fiber := fun rival : Fin population =>
    (Finset.univ : Finset (Fin (recoveryTrials population) → Fin population)).filter
      (fun draw => (rival.val : Int) ≠ message ∧
        ∀ index, draw index ∉ goodQueries message (rival.val : Int) b population)
  have covered : survivingRivalEvent message b population ⊆
      (Finset.univ : Finset (Fin population)).biUnion fiber := by
    intro draw member
    obtain ⟨rival, different, survives⟩ := (Finset.mem_filter.mp member).2
    exact Finset.mem_biUnion.mpr ⟨rival, Finset.mem_univ _,
      Finset.mem_filter.mpr ⟨Finset.mem_univ _, different, survives⟩⟩
  have each : ∀ rival : Fin population,
      population * ((fiber rival).card * 2 ^ 129) ≤ population ^ recoveryTrials population := by
    intro rival
    by_cases same : (rival.val : Int) = message
    · simp only [fiber, same, ne_eq, not_true_eq_false, false_and,
        Finset.filter_false, Finset.card_empty, Nat.zero_mul, Nat.mul_zero, Nat.zero_le]
    · have bound := recovery_count_budget message (rival.val : Int) inverse b population
        largeB even wide byteWidth canonicalMessage ⟨by omega, by have below := rival.isLt; omega⟩
        (by omega) inverseLaw
      simpa only [fiber, same, ne_eq, not_false_eq_true, true_and, Fintype.card_subtype,
        Nat.mul_assoc] using bound
  have total : population * ((∑ rival : Fin population, (fiber rival).card) * 2 ^ 129) ≤
      population * population ^ recoveryTrials population := by
    calc
      _ = ∑ rival : Fin population, population * ((fiber rival).card * 2 ^ 129) := by
        rw [Finset.sum_mul, Finset.mul_sum]
      _ ≤ ∑ _rival : Fin population, population ^ recoveryTrials population :=
        Finset.sum_le_sum (fun rival _ => each rival)
      _ = _ := by simp
  have sumBound := Nat.le_of_mul_le_mul_left total (by omega : 0 < population)
  have counted : (survivingRivalEvent message b population).card ≤
      ∑ rival : Fin population, (fiber rival).card :=
    (Finset.card_le_card covered).trans Finset.card_biUnion_le
  exact (Nat.mul_le_mul_right (2 ^ 129) counted).trans sumBound

end Cryptopals.PaddingUniformBudget
