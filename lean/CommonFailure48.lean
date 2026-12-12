import FiniteCommonFailure
import PaddingBlindingUnitGap48

set_option autoImplicit false

/-! A single event simultaneously covers all schedules using the same sample.
    It is exactly the exhaustion event at the largest permitted budget. -/
namespace Cryptopals.CommonFailure48

open FiniteCommonFailure PaddingBlindingUnitGap48

theorem absent_prefix (n : Nat) (accept : Nat → Bool) (start small large : Nat)
    (le : small ≤ large) (h : (scan n accept start large).answer = none) :
    (scan n accept start small).answer = none := by
  induction small generalizing start large with
  | zero => rfl
  | succ k ih =>
    cases large with
    | zero => omega
    | succ r =>
      by_cases yes : accept (nextUnit n start) = true
      · simp [scan, yes] at h
      · simp only [scan, yes] at h ⊢
        exact ih _ r (Nat.le_of_succ_le_succ le) h

def fails (n b cap m : Nat) (budget : Fin (cap + 1)) : Prop :=
  m ∈ exhausted n b budget.val

theorem exact_common (n b cap : Nat) (population : Finset Nat)
    (includes : units n ⊆ population) :
    common population (fails n b cap) = exhausted n b cap := by
  ext m
  rw [mem_common]
  constructor
  · intro h
    exact h.2 ⟨cap, Nat.lt_succ_self cap⟩
  · intro hm
    obtain ⟨unit, initial, absent⟩ := Finset.mem_filter.mp hm
    refine ⟨includes unit, fun budget => ?_⟩
    exact Finset.mem_filter.mpr ⟨unit, initial,
      absent_prefix _ _ _ _ _ (Nat.le_of_lt_succ budget.isLt) absent⟩

theorem simultaneous (p q b cap e : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b)
    (large : 2 ^ (e + 3) ≤ b) (budget : cap < 2 ^ e)
    (population : Finset Nat) (includes : units (p * q) ⊆ population)
    (bounded : population ⊆ Finset.range (p * q)) :
    population.card < (common population (fails (p * q) b cap)).card * 2 ^ (e + 20) := by
  rw [exact_common _ _ _ _ includes]
  have size := Finset.card_le_card bounded
  rw [Finset.card_range] at size
  exact lt_of_le_of_lt size
    (exhausted_fraction_lower p q b cap e hp hq lp lq wide bytes large budget)

theorem repeated {Ω : Type*} {samples : Finset Ω} {input : Ω → Nat}
    (p q b cap e : Nat)
    (hp : p.Prime) (hq : q.Prime) (lp : 3 ≤ p) (lq : 3 ≤ q)
    (wide : 3 * b ≤ p * q) (bytes : p * q < 65536 * b)
    (large : 2 ^ (e + 3) ≤ b) (budget : cap < 2 ^ e)
    (population : Finset Nat) (includes : units (p * q) ⊆ population)
    (bounded : population ⊆ Finset.range (p * q))
    (law : UniformMarginal samples population input)
    (schedule : Ω → List (Fin (cap + 1))) :
    samples.card < (selected samples (fun ω (choices : List (Fin (cap + 1))) =>
      ∀ j ∈ choices, fails (p * q) b cap (input ω) j) schedule).card * 2 ^ (e + 20) :=
  repeated_lower law _ schedule _
    (simultaneous p q b cap e hp hq lp lq wide bytes large budget population includes bounded)

end Cryptopals.CommonFailure48
