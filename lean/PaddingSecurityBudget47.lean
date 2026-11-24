import PaddingUniformBudget

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingSecurityBudget47
open Cryptopals.PaddingUniformBudget
open PaddingIntervals PaddingSeparationCount

def recoveryTrialsFor (bits population : Nat) : Nat :=
  separationBlock * (bits + population.size)

def samplerAttemptsFor (bits trials : Nat) : Nat :=
  bits + trials.size

theorem recovery_count_budget_bits (bits : Nat)
    (message rival inverse b : Int) (population : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int))
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    population * Fintype.card {draw : Fin (recoveryTrialsFor bits population) → Fin population //
      ∀ index, draw index ∉ goodQueries message rival b population} * 2 ^ bits ≤
        population ^ recoveryTrialsFor bits population := by
  classical
  rw [CollisionUniformCounting.avoidance_count]
  have covered := good_queries_covered message rival inverse b population
    largeB even wide byteWidth canonicalMessage canonicalRival different inverseLaw
  have within := Finset.card_le_univ (s := goodQueries message rival b population)
  simp only [Fintype.card_fin] at within
  have half := CollisionProbabilityBudget.good_choice_block_halves population
    (goodQueries message rival b population).card separationBlock within (by decide) covered
  exact CollisionProbabilityBudget.block_union_budget population
    (goodQueries message rival b population).card separationBlock population bits
    population.size half (Nat.le_of_lt (Nat.lt_size_self population))

theorem sampler_count_budget_bits (bits population wordSpace trials : Nat)
    (within : population ≤ wordSpace) (half : wordSpace ≤ 2 * population) :
    trials * (wordSpace - population) ^ samplerAttemptsFor bits trials * 2 ^ bits ≤
      wordSpace ^ samplerAttemptsFor bits trials := by
  exact CollisionProbabilityBudget.power_rate_union_budget wordSpace
    (wordSpace - population) 1 (samplerAttemptsFor bits trials) trials bits
    trials.size (by omega) (by simp [samplerAttemptsFor])
    (Nat.le_of_lt (Nat.lt_size_self trials))

noncomputable def survivingRivalEventFor (bits : Nat)
    (message b : Int) (population : Nat) :
    Finset (Fin (recoveryTrialsFor bits population) → Fin population) := by
  classical
  exact Finset.univ.filter (fun draw => ∃ rival : Fin population,
    (rival.val : Int) ≠ message ∧
      ∀ index, draw index ∉ goodQueries message (rival.val : Int) b population)

theorem all_rivals_count_budget_bits (bits : Nat)
    (message inverse b : Int) (population : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    (survivingRivalEventFor bits message b population).card * 2 ^ bits ≤
      population ^ recoveryTrialsFor bits population := by
  classical
  let fiber := fun rival : Fin population =>
    (Finset.univ : Finset (Fin (recoveryTrialsFor bits population) → Fin population)).filter
      (fun draw => (rival.val : Int) ≠ message ∧
        ∀ index, draw index ∉ goodQueries message (rival.val : Int) b population)
  have covered : survivingRivalEventFor bits message b population ⊆
      (Finset.univ : Finset (Fin population)).biUnion fiber := by
    intro draw member
    obtain ⟨rival, different, survives⟩ := (Finset.mem_filter.mp member).2
    exact Finset.mem_biUnion.mpr ⟨rival, Finset.mem_univ _,
      Finset.mem_filter.mpr ⟨Finset.mem_univ _, different, survives⟩⟩
  have each : ∀ rival : Fin population,
      population * ((fiber rival).card * 2 ^ bits) ≤
        population ^ recoveryTrialsFor bits population := by
    intro rival
    by_cases same : (rival.val : Int) = message
    · simp only [fiber, same, ne_eq, not_true_eq_false, false_and,
        Finset.filter_false, Finset.card_empty, Nat.zero_mul, Nat.mul_zero, Nat.zero_le]
    · have bound := recovery_count_budget_bits bits message (rival.val : Int)
        inverse b population largeB even wide byteWidth canonicalMessage
        ⟨by omega, by have below := rival.isLt; omega⟩ (by omega) inverseLaw
      simpa only [fiber, same, ne_eq, not_false_eq_true, true_and,
        Fintype.card_subtype, Nat.mul_assoc] using bound
  have total :
      population * ((∑ rival : Fin population, (fiber rival).card) * 2 ^ bits) ≤
        population * population ^ recoveryTrialsFor bits population := by
    calc
      _ = ∑ rival : Fin population, population * ((fiber rival).card * 2 ^ bits) := by
        rw [Finset.sum_mul, Finset.mul_sum]
      _ ≤ ∑ _rival : Fin population,
          population ^ recoveryTrialsFor bits population :=
        Finset.sum_le_sum (fun rival _ => each rival)
      _ = _ := by simp
  have sumBound := Nat.le_of_mul_le_mul_left total (by omega : 0 < population)
  have counted : (survivingRivalEventFor bits message b population).card ≤
      ∑ rival : Fin population, (fiber rival).card :=
    (Finset.card_le_card covered).trans Finset.card_biUnion_le
  exact (Nat.mul_le_mul_right (2 ^ bits) counted).trans sumBound

end Cryptopals.PaddingSecurityBudget47
