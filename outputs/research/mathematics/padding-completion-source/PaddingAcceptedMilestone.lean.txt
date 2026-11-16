import PaddingSourceController

set_option autoImplicit false

namespace Cryptopals.PaddingAcceptedMilestone
open PaddingIntervals PaddingOracleHostRefine PaddingBandProgress PaddingSourceSeek

/-- A witness used only in proofs, not supplied to any source search. -/
theorem milestone_accepted (message first modulus b : Int)
    (canonical : 0 ≤ message ∧ message < modulus)
    (initial : PrefixAccepted message modulus b) :
    PrefixAccepted (message * milestoneMultiplier message first modulus) modulus b := by
  have residual := milestone_residue message first modulus
  have congruent : (message * milestoneMultiplier message first modulus) % modulus = message := by
    have decomposition : message * milestoneMultiplier message first modulus =
        message + milestoneQuotient message first * modulus := by omega
    rw [decomposition, Int.add_mul_emod_self_right,
      Int.emod_eq_of_lt canonical.1 canonical.2]
  unfold PrefixAccepted at initial ⊢
  rw [congruent]
  rw [Int.emod_eq_of_lt canonical.1 canonical.2] at initial
  exact initial

theorem accepted_milestone_in_window (interval : Interval) (message first modulus b : Int)
    (canonical : 0 ≤ message ∧ message < modulus)
    (inside : Contains interval message)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus) (firstNonnegative : 0 ≤ first) :
    (window interval modulus b (milestoneQuotient message first)).first ≤
        milestoneMultiplier message first modulus ∧
      milestoneMultiplier message first modulus ≤
        (window interval modulus b (milestoneQuotient message first)).last ∧
      PrefixAccepted (message * milestoneMultiplier message first modulus) modulus b := by
  have messagePositive : 0 < message := by dsimp only [Contains] at inside; omega
  have positive := multiplier_milestone_positive message first modulus messagePositive
    firstNonnegative positiveModulus
  have residual : 2 * b ≤ message * milestoneMultiplier message first modulus -
        milestoneQuotient message first * modulus ∧
      message * milestoneMultiplier message first modulus -
        milestoneQuotient message first * modulus < 3 * b := by
    rw [milestone_residue]
    dsimp only [Contains] at inside
    omega
  have bounds := bounded_multiplier_search interval (milestoneMultiplier message first modulus)
    (milestoneQuotient message first) modulus b message positive (by omega) inside residual
  refine ⟨bounds.1, bounds.2, milestone_accepted message first modulus b canonical ?_⟩
  apply (prefix_interval message modulus b canonical).mpr
  change 2 * b ≤ message ∧ message ≤ 3 * b - 1
  dsimp only [Contains] at inside
  omega

theorem accepted_milestone_quotient_bounds (interval : Interval) (message first b : Int)
    (inside : Contains interval message)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b)
    (_positiveB : 0 < b) :
    first ≤ milestoneQuotient message first ∧ milestoneQuotient message first < first + 3 * b := by
  have limits : 2 * b ≤ message ∧ message < 3 * b := by dsimp only [Contains] at inside; omega
  have bounds := quotient_milestone_bounds message first (by omega)
  omega

theorem empty_chain_before_target (interval : Interval) (modulus b first next target : Int)
    (skipped : List PaddingOracleSourceTrace.Band)
    (chain : EmptyChain interval modulus b first next skipped)
    (afterStart : first ≤ target)
    (nonempty : (window interval modulus b target).first ≤ (window interval modulus b target).last) :
    next ≤ target := by
  induction skipped generalizing first with
  | nil => change first = next at chain; omega
  | cons current rest ih =>
    obtain ⟨same, empty, later⟩ := chain
    subst current
    have different : first ≠ target := by intro equal; subst target; omega
    exact ih (first + 1) later (by omega)

theorem seek_before_target (interval : Interval) (modulus b first target : Int) (fuel : Nat)
    (range : first ≤ target ∧ target < first + (fuel : Int))
    (nonempty : (window interval modulus b target).first ≤ (window interval modulus b target).last) :
    ∃ next, (seek interval modulus b first fuel).answer = some next ∧ first ≤ next ∧ next ≤ target := by
  have present := seek_complete interval modulus b first target fuel range nonempty
  cases found : (seek interval modulus b first fuel).answer with
  | none => exact False.elim (present found)
  | some next =>
    have shape := found_shape interval modulus b first next fuel found
    have displacement := chain_length interval modulus b first next _ shape.1
    exact ⟨next, rfl, by omega,
      empty_chain_before_target interval modulus b first next target _ shape.1 range.1 nonempty⟩

end Cryptopals.PaddingAcceptedMilestone
