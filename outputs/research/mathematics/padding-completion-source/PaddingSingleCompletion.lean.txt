import PaddingAcceptedMilestone

set_option autoImplicit false

namespace Cryptopals.PaddingSingleCompletion
open PaddingIntervals PaddingOracleSourceTrace PaddingSourceScan PaddingSourceSeek
open PaddingSourceSingle PaddingAcceptedMilestone PaddingBandProgress

theorem scan_reaches_hit (oracle : Int → Bool) (first last hit : Int) (fuel : Nat)
    (bounds : first ≤ hit ∧ hit ≤ last) (accepted : oracle hit = true)
    (enough : (hit - first + 1).toNat ≤ fuel) :
    (scan oracle first last fuel).answer ≠ none := by
  intro absent
  have detail := PaddingSourceScan.absent_properties oracle first last fuel absent
  have reached : hit < first + ((scan oracle first last fuel).calls : Int) := by
    have count := detail.1
    omega
  have rejected := detail.2 hit bounds.1 reached
  rw [accepted] at rejected
  contradiction

/-- Complete discovery of an accepted target in the bounded quotient range.
    The target is a correctness witness, never a source-program parameter. -/
theorem search_reaches_target (oracle : Int → Bool) (interval : Interval)
    (modulus b target hit : Int) (width : Nat) (first : Int) (fuel : Nat)
    (positiveB : 0 < b) (positiveWidth : 0 < width)
    (targetLower : first ≤ target) (targetUpper : target < first + 3 * b)
    (hitBounds : (window interval modulus b target).first ≤ hit ∧
      hit ≤ (window interval modulus b target).last)
    (accepted : oracle hit = true)
    (widths : ∀ quotient, first ≤ quotient → quotient ≤ target →
      ((window interval modulus b quotient).last -
        (window interval modulus b quotient).first + 1).toNat ≤ width)
    (enough : (target - first + 1).toNat * width ≤ fuel) :
    (search oracle interval modulus b first fuel).answer ≠ none := by
  induction fuel using Nat.strongRecOn generalizing first with
  | ind fuel ih =>
    intro absent
    have positiveDistance : 1 ≤ (target - first + 1).toNat := by omega
    have oneCost : width ≤ (target - first + 1).toNat * width := by
      simpa only [Nat.one_mul] using Nat.mul_le_mul_right width positiveDistance
    cases fuel with
    | zero => omega
    | succ budget =>
      have targetNonempty : (window interval modulus b target).first ≤
          (window interval modulus b target).last := by omega
      have inRange : first ≤ target ∧ target < first + ((3 * b).toNat : Int) := by omega
      obtain ⟨next, located, nextLower, nextUpper⟩ :=
        seek_before_target interval modulus b first target (3 * b).toNat inRange targetNonempty
      have shape := found_shape interval modulus b first next (3 * b).toNat located
      have consumes := PaddingSourceScan.nonempty_consumes oracle
        (window interval modulus b next).first (window interval modulus b next).last
        (budget + 1) shape.2.1 (by omega)
      cases scanned : (scan oracle (window interval modulus b next).first
          (window interval modulus b next).last (budget + 1)).answer with
      | some value =>
        simp only [search, located, scanned, reduceCtorEq] at absent
      | none =>
        have count := PaddingSourceScan.absent_properties oracle
          (window interval modulus b next).first (window interval modulus b next).last
          (budget + 1) scanned
        have bandWidth := widths next nextLower nextUpper
        have used : (scan oracle (window interval modulus b next).first
            (window interval modulus b next).last (budget + 1)).calls ≤ width := by
          have counted := count.1
          omega
        by_cases final : next = target
        · subst next
          have cost : (hit - (window interval modulus b target).first + 1).toNat ≤ budget + 1 := by
            omega
          exact scan_reaches_hit oracle _ _ hit (budget + 1) hitBounds accepted cost scanned
        · have nextDistance : (target - (next + 1) + 1).toNat + 1 ≤
              (target - first + 1).toNat := by omega
          have costStep : (target - (next + 1) + 1).toNat * width + width ≤
              (target - first + 1).toNat * width := by
            simpa only [Nat.add_mul, Nat.one_mul] using Nat.mul_le_mul_right width nextDistance
          have twoCost : 2 * width ≤ (target - first + 1).toNat * width := by
            apply Nat.mul_le_mul_right width
            omega
          have remaining : (scan oracle (window interval modulus b next).first
              (window interval modulus b next).last (budget + 1)).calls < budget + 1 := by omega
          rw [search, located] at absent
          dsimp only at absent
          rw [scanned, dite_eq_left remaining, dite_eq_left consumes] at absent
          apply ih (budget + 1 - (scan oracle (window interval modulus b next).first
              (window interval modulus b next).last (budget + 1)).calls)
            (by omega) (next + 1) (by omega) (by omega) ?_ ?_ absent
          · intro quotient lower upper
            exact widths quotient (by omega) upper
          · omega

def windowQueryCap (modulus b first : Int) : Nat :=
  (3 * b + (first + 3 * b) * modulus).toNat + 1

theorem window_width_bound (interval : Interval) (modulus b first quotient : Int)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus) (firstNonnegative : 0 ≤ first)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b)
    (range : first ≤ quotient ∧ quotient < first + 3 * b) :
    ((window interval modulus b quotient).last -
      (window interval modulus b quotient).first + 1).toNat ≤ windowQueryCap modulus b first := by
  have product := Int.mul_nonneg (show 0 ≤ quotient by omega) (show 0 ≤ modulus by omega)
  have maximumProduct := Int.mul_le_mul_of_nonneg_right
    (show quotient ≤ first + 3 * b by omega) (show 0 ≤ modulus by omega)
  have positiveFirst := PaddingSourceController.ceil_positive
    (2 * b + quotient * modulus) interval.2 (by omega) (by omega)
  have divisionNonnegative := Int.ediv_nonneg
    (show 0 ≤ 3 * b - 1 + quotient * modulus by omega) (show 0 ≤ interval.1 by omega)
  have divisionProduct := Int.mul_le_mul_of_nonneg_left
    (show 1 ≤ interval.1 by omega) divisionNonnegative
  simp only [Int.mul_one] at divisionProduct
  have decomposition := Int.mul_ediv_add_emod (3 * b - 1 + quotient * modulus) interval.1
  have remainder := Int.emod_nonneg (3 * b - 1 + quotient * modulus) (by omega : interval.1 ≠ 0)
  change _ ≤ (3 * b + (first + 3 * b) * modulus).toNat + 1
  change 0 < (window interval modulus b quotient).first at positiveFirst
  change 0 ≤ (window interval modulus b quotient).last at divisionNonnegative
  change (window interval modulus b quotient).last ≤
    (window interval modulus b quotient).last * interval.1 at divisionProduct
  change interval.1 * (window interval modulus b quotient).last + _ = _ at decomposition
  rw [Int.mul_comm interval.1] at decomposition
  omega

def singleQueryBudget (modulus b first : Int) : Nat :=
  (3 * b).toNat * windowQueryCap modulus b first

theorem single_search_complete (oracle : Int → Bool) (interval : Interval)
    (message modulus b first : Int) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus) (inside : Contains interval message)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus) (firstNonnegative : 0 ≤ first)
    (honest : ∀ multiplier, oracle multiplier = true ↔ PrefixAccepted (message * multiplier) modulus b)
    (enough : singleQueryBudget modulus b first ≤ fuel) :
    (search oracle interval modulus b first fuel).answer ≠ none := by
  have bounds := accepted_milestone_in_window interval message first modulus b
    canonical inside domain positiveB positiveModulus firstNonnegative
  have range := accepted_milestone_quotient_bounds interval message first b inside domain positiveB
  apply search_reaches_target oracle interval modulus b (milestoneQuotient message first)
    (milestoneMultiplier message first modulus) (windowQueryCap modulus b first) first fuel
    positiveB (by unfold windowQueryCap; omega) range.1 range.2 ⟨bounds.1, bounds.2.1⟩
    ((honest _).mpr bounds.2.2)
  · intro quotient lower upper
    apply window_width_bound interval modulus b first quotient positiveB positiveModulus firstNonnegative domain
    omega
  · have distance : (milestoneQuotient message first - first + 1).toNat ≤ (3 * b).toNat := by omega
    exact Nat.le_trans (Nat.mul_le_mul_right _ distance) enough

theorem congruent_one_accepted (message modulus b turns : Int)
    (initial : PrefixAccepted message modulus b) :
    PrefixAccepted (message * (modulus * turns + 1)) modulus b := by
  have value : message * (modulus * turns + 1) = message + (message * turns) * modulus := by
    rw [Int.mul_add, Int.mul_one, Int.mul_assoc, Int.mul_comm modulus turns]
    omega
  unfold PrefixAccepted at initial ⊢
  rw [value, Int.add_mul_emod_self_right]
  exact initial

def linearQueryBudget (modulus : Int) : Nat := modulus.toNat + 1

theorem linear_search_complete (oracle : Int → Bool) (message modulus b first : Int) (fuel : Nat)
    (positiveModulus : 0 < modulus)
    (initial : PrefixAccepted message modulus b)
    (honest : ∀ multiplier, oracle multiplier = true ↔ PrefixAccepted (message * multiplier) modulus b)
    (enough : linearQueryBudget modulus ≤ fuel) :
    (PaddingSourceController.linear oracle first fuel).answer ≠ none := by
  let hit := milestoneQuotient modulus (first - 1) + 1
  have range := quotient_milestone_bounds modulus (first - 1) positiveModulus
  have accepted : oracle hit = true := by
    apply (honest hit).mpr
    exact congruent_one_accepted message modulus b ((first - 1) / modulus + 1) initial
  apply scan_reaches_hit oracle first (first + (fuel : Int) - 1) hit fuel
  · dsimp only [hit]
    unfold linearQueryBudget at enough
    omega
  · exact accepted
  · dsimp only [hit]
    unfold linearQueryBudget at enough
    omega

def choiceQueryBudget (modulus b : Int) (state : State) : Nat :=
  match state.previous with
  | none => linearQueryBudget modulus
  | some previous =>
      match state.intervals with
      | [interval] => singleQueryBudget modulus b
          (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus)
      | _ => linearQueryBudget modulus

theorem choice_search_complete (oracle : Int → Bool) (message modulus b : Int)
    (state : State) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : PaddingSourceController.StateDomain b state)
    (inside : PaddingOracleHistory.ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔ PrefixAccepted (message * multiplier) modulus b)
    (enough : choiceQueryBudget modulus b state ≤ fuel) :
    (PaddingSourceController.choose oracle modulus b state fuel).answer ≠ none := by
  obtain ⟨interval, member, limits⟩ := inside
  have intervalDomain := domain.1 interval member
  have initial : PrefixAccepted message modulus b := by
    apply (prefix_interval message modulus b canonical).mpr
    change 2 * b ≤ message ∧ message ≤ 3 * b - 1
    dsimp only [Contains] at limits
    omega
  cases previous : state.previous with
  | none =>
    simp only [PaddingSourceController.choose, choiceQueryBudget, previous] at enough ⊢
    exact linear_search_complete oracle message modulus b _ fuel positiveModulus initial honest enough
  | some value =>
    cases intervals : state.intervals with
    | nil => simp only [intervals, List.not_mem_nil] at member
    | cons head rest =>
      cases rest with
      | nil =>
        have equal : interval = head := by simpa only [intervals, List.mem_singleton] using member
        subst interval
        have nonnegative := PaddingSourceController.initial_quotient_nonnegative
          head value modulus b positiveModulus positiveB (domain.2 value previous) intervalDomain
        simp only [PaddingSourceController.choose, choiceQueryBudget, previous, intervals] at enough ⊢
        exact single_search_complete oracle head message modulus b _ fuel canonical limits intervalDomain
          positiveB positiveModulus nonnegative honest enough
      | cons second tail =>
        simp only [PaddingSourceController.choose, choiceQueryBudget, previous, intervals,
          List.length_cons, ite_eq_left (by omega : 1 < tail.length + 1 + 1)] at enough ⊢
        exact linear_search_complete oracle message modulus b _ fuel positiveModulus initial honest enough

theorem choice_produces_source_step (oracle : Int → Bool) (message modulus b : Int)
    (state : State) (fuel : Nat)
    (canonical : 0 ≤ message ∧ message < modulus)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : PaddingSourceController.StateDomain b state)
    (inside : PaddingOracleHistory.ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔ PrefixAccepted (message * multiplier) modulus b)
    (notDone : sourceDone state.intervals = false)
    (enough : choiceQueryBudget modulus b state ≤ fuel) :
    ∃ hit, (PaddingSourceController.choose oracle modulus b state fuel).answer = some hit ∧
      0 < hit ∧
      SourceExecution (fun multiplier => oracle multiplier = true) modulus b
        (nextState state (PaddingSourceController.selectedStep modulus b state
          (PaddingSourceController.choose oracle modulus b state fuel) hit)) state
        [PaddingSourceController.selectedStep modulus b state
          (PaddingSourceController.choose oracle modulus b state fuel) hit] := by
  have complete := choice_search_complete oracle message modulus b state fuel canonical
    positiveB positiveModulus domain inside honest enough
  cases found : (PaddingSourceController.choose oracle modulus b state fuel).answer with
  | none => exact False.elim (complete found)
  | some hit =>
    have spec := PaddingSourceController.choose_spec oracle modulus b state fuel
    have detail := spec.2.2.2 hit found
    have positive := PaddingSourceController.choice_positive oracle modulus b state fuel hit
      positiveB positiveModulus domain found
    refine ⟨hit, rfl, positive, notDone, positive, detail.1, spec.2.1, detail.2.1, rfl, ?_, rfl⟩
    simp only [PaddingSourceController.selectedStep, spec.2.2.1]

end Cryptopals.PaddingSingleCompletion
