import FinitePrefixProductBudget
import Mathlib.Data.Fintype.Sum

set_option autoImplicit false

/-! An integer tail bound for prefix-dependent tests. Each step has its own
denominator and upper numerator for the probability of a marked outcome. -/
namespace Cryptopals.FinitePrefixTailBudget

open FiniteStoppedWindow FinitePrefixBudget FinitePrefixProductBudget
open scoped BigOperators

variable {Ω α State : Type*} {total : Nat}

/-- Numerators of the independent Bernoulli tail with the given per-step
weights. The denominator is the product of the step scales. -/
def tailWeight (scale marked : Nat → Nat) : Nat → Nat → Nat
  | 0, 0 => 1
  | 0, _ + 1 => 0
  | steps + 1, 0 => scale steps * tailWeight scale marked steps 0
  | steps + 1, needed + 1 =>
      (scale steps - marked steps) * tailWeight scale marked steps (needed + 1) +
        marked steps * tailWeight scale marked steps needed

theorem tailWeight_zero (scale marked : Nat → Nat) (steps : Nat) :
    tailWeight scale marked steps 0 = ∏ i ∈ Finset.range steps, scale i := by
  induction steps with
  | zero => simp [tailWeight]
  | succ steps ih => rw [tailWeight, Finset.prod_range_succ, ih, Nat.mul_comm]

theorem tailWeight_above (scale marked : Nat → Nat) (steps needed : Nat) (above : steps < needed) :
    tailWeight scale marked steps needed = 0 := by
  induction steps generalizing needed with
  | zero =>
    cases needed with
    | zero => omega
    | succ needed => rfl
  | succ steps ih =>
    cases needed with
    | zero => omega
    | succ needed =>
      rw [tailWeight, ih (needed + 1) (by omega), ih needed (by omega)]
      simp

private theorem count_congr {left right : Ω → Prop} (same : ∀ w, left w ↔ right w) :
    count left = count right :=
  Nat.card_congr (Equiv.subtypeEquivRight same)

private theorem count_empty (event : Ω → Prop) (empty : ∀ w, ¬event w) : count event = 0 := by
  let : IsEmpty {w // event w} := ⟨fun w => empty w.val w.property⟩
  simp [count]

private theorem count_all : count (fun _ : Ω => True) = Nat.card Ω :=
  Nat.card_congr (Equiv.subtypeUnivEquiv fun _ => True.intro)

private theorem count_disjoint [Finite Ω] (left right : Ω → Prop) (separate : Disjoint left right) :
    count (fun w => left w ∨ right w) = count left + count right := by
  classical
  exact (Nat.card_congr (subtypeOrEquiv left right separate)).trans Nat.card_sum

theorem step_tail_budget [Finite α] [Nonempty α] [Fintype State]
    (rule : Rule α total State) (prior : State → Nat) (next : Words α total → Nat)
    (test : (state : State) → Words α (rule.width state) → Prop)
    (scale marked needed : Nat) (allocated : marked ≤ scale)
    (onMark : ∀ w, rule.event test w → next w = prior (rule.read w) + 1)
    (onMiss : ∀ w, ¬rule.event test w → next w = prior (rule.read w))
    (localBound : ∀ state, prior state = needed →
      scale * count (test state) ≤ marked * Nat.card α ^ rule.width state) :
    scale * count (fun w => needed + 1 ≤ next w) ≤
      (scale - marked) * count (fun w => needed + 1 ≤ prior (rule.read w)) +
        marked * count (fun w => needed ≤ prior (rule.read w)) := by
  let above (w : Words α total) := needed + 1 ≤ prior (rule.read w)
  let exactLevel (w : Words α total) := prior (rule.read w) = needed
  have adjacent : ∀ w, (needed ≤ prior (rule.read w)) ↔ above w ∨ exactLevel w := by
    intro w
    dsimp [above, exactLevel]
    omega
  have update : ∀ w, needed + 1 ≤ next w ↔ above w ∨ (exactLevel w ∧ rule.event test w) := by
    intro w
    by_cases hit : rule.event test w
    · rw [onMark w hit]
      simp only [hit, and_true, Nat.add_le_add_iff_right]
      exact adjacent w
    · rw [onMiss w hit]
      simp [above, hit]
  have distinct : Disjoint above exactLevel := by
    intro p hp he w hw
    have ha := hp w hw
    have hb := he w hw
    dsimp [above, exactLevel] at ha hb
    omega
  have exclusive : Disjoint above (fun w => exactLevel w ∧ rule.event test w) :=
    distinct.mono_right fun _ h => h.1
  have sliceBound : scale * count (fun w => exactLevel w ∧ rule.event test w) ≤
      marked * count exactLevel :=
    history_budget rule (fun state => prior state = needed) test scale marked localBound
  rw [count_congr update, count_disjoint _ _ exclusive, count_congr adjacent, count_disjoint _ _ distinct,
    Nat.mul_add]
  calc
    _ ≤ scale * count above + marked * count exactLevel := Nat.add_le_add_left sliceBound _
    _ = _ := by
      rw [Nat.mul_add, ← Nat.add_assoc, ← Nat.add_mul, Nat.sub_add_cancel allocated]

theorem prefix_tail_budget [Finite α] [Nonempty α]
    {States : Nat → Type*} [∀ i, Fintype (States i)]
    (rules : (i : Nat) → Rule α total (States i)) (score : (i : Nat) → States i → Nat)
    (test : (i : Nat) → (s : States i) → Words α ((rules i).width s) → Prop)
    (scale marked : Nat → Nat) (steps : Nat)
    (initial : ∀ w, score 0 ((rules 0).read w) = 0)
    (allocated : ∀ i < steps, marked i ≤ scale i)
    (onMark : ∀ i < steps, ∀ w, (rules i).event (test i) w →
      score (i + 1) ((rules (i + 1)).read w) = score i ((rules i).read w) + 1)
    (onMiss : ∀ i < steps, ∀ w, ¬(rules i).event (test i) w →
      score (i + 1) ((rules (i + 1)).read w) = score i ((rules i).read w))
    (localBound : ∀ i < steps, ∀ state,
      scale i * count (test i state) ≤ marked i * Nat.card α ^ (rules i).width state)
    (needed : Nat) :
    (∏ i ∈ Finset.range steps, scale i) *
      count (fun w => needed ≤ score steps ((rules steps).read w)) ≤
        tailWeight scale marked steps needed * Nat.card (Words α total) := by
  induction steps generalizing needed with
  | zero =>
    cases needed with
    | zero => simp only [tailWeight_zero, Nat.zero_le, count_all, le_refl]
    | succ needed =>
      have empty : count (fun w => needed + 1 ≤ score 0 ((rules 0).read w)) = 0 := by
        apply count_empty
        intro w
        rw [initial]
        omega
      rw [empty, tailWeight]
      simp
  | succ steps ih =>
    cases needed with
    | zero => simp only [tailWeight_zero, Nat.zero_le, count_all, le_refl]
    | succ needed =>
      let before := ∏ i ∈ Finset.range steps, scale i
      let mass (k : Nat) := count (fun w => k ≤ score steps ((rules steps).read w))
      let nextMass := count (fun w => needed + 1 ≤ score (steps + 1) ((rules (steps + 1)).read w))
      have stepWithin := Nat.lt_succ_self steps
      have step := step_tail_budget (rules steps) (score steps)
        (fun w => score (steps + 1) ((rules (steps + 1)).read w)) (test steps)
        (scale steps) (marked steps) needed (allocated steps stepWithin)
        (onMark steps stepWithin) (onMiss steps stepWithin) (fun s _ => localBound steps stepWithin s)
      have prior (k : Nat) : before * mass k ≤ tailWeight scale marked steps k * Nat.card (Words α total) :=
        ih (fun i hi => allocated i (hi.trans stepWithin))
          (fun i hi => onMark i (hi.trans stepWithin)) (fun i hi => onMiss i (hi.trans stepWithin))
          (fun i hi => localBound i (hi.trans stepWithin)) k
      rw [Finset.prod_range_succ, tailWeight]
      change (before * scale steps) * nextMass ≤ _
      calc
        _ = before * (scale steps * nextMass) := Nat.mul_assoc ..
        _ ≤ before * ((scale steps - marked steps) * mass (needed + 1) + marked steps * mass needed) :=
          Nat.mul_le_mul_left _ step
        _ = (scale steps - marked steps) * (before * mass (needed + 1)) +
            marked steps * (before * mass needed) := by
          rw [Nat.mul_add]
          ac_rfl
        _ ≤ (scale steps - marked steps) * (tailWeight scale marked steps (needed + 1) * Nat.card (Words α total)) +
            marked steps * (tailWeight scale marked steps needed * Nat.card (Words α total)) :=
          Nat.add_le_add (Nat.mul_le_mul_left _ (prior (needed + 1))) (Nat.mul_le_mul_left _ (prior needed))
        _ = _ := by
          rw [Nat.add_mul, Nat.mul_assoc, Nat.mul_assoc]

/-- A trajectory with a positive final rank can miss at most its initial rank
minus one marked steps, provided each miss strictly lowers a positive rank. -/
theorem terminal_rank_requires_marks (rank score : Nat → Nat) (event : Nat → Prop) (steps initialRank : Nat)
    (rankBound : rank 0 ≤ initialRank) (initial : score 0 = 0)
    (nonincreasing : ∀ i < steps, rank (i + 1) ≤ rank i)
    (strictOnMiss : ∀ i < steps, ¬event i → 0 < rank (i + 1) → rank (i + 1) < rank i)
    (onMark : ∀ i < steps, event i → score (i + 1) = score i + 1)
    (onMiss : ∀ i < steps, ¬event i → score (i + 1) = score i)
    (unfinished : 0 < rank steps) :
    steps + 1 - initialRank ≤ score steps := by
  have invariant (i : Nat) (within : i ≤ steps) (positive : 0 < rank i) :
      rank i + i ≤ rank 0 + score i := by
    induction i with
    | zero => simp [initial]
    | succ i ih =>
      have prev := nonincreasing i within
      have earlier := ih (Nat.le_of_succ_le within) (positive.trans_le prev)
      by_cases hit : event i
      · have nextScore := onMark i within hit
        omega
      · have nextScore := onMiss i within hit
        have drop := strictOnMiss i within hit positive
        omega
  have result := invariant steps (Nat.le_refl _) unfinished
  omega

theorem prefix_terminal_tail_budget [Finite α] [Nonempty α]
    {States : Nat → Type*} [∀ i, Fintype (States i)]
    (rules : (i : Nat) → Rule α total (States i)) (score : (i : Nat) → States i → Nat)
    (test : (i : Nat) → (s : States i) → Words α ((rules i).width s) → Prop)
    (rank : Words α total → Nat → Nat) (scale marked : Nat → Nat) (steps initialRank : Nat)
    (rankBound : ∀ w, rank w 0 ≤ initialRank)
    (initial : ∀ w, score 0 ((rules 0).read w) = 0)
    (nonincreasing : ∀ i < steps, ∀ w, rank w (i + 1) ≤ rank w i)
    (strictOnMiss : ∀ i < steps, ∀ w, ¬(rules i).event (test i) w →
      0 < rank w (i + 1) → rank w (i + 1) < rank w i)
    (allocated : ∀ i < steps, marked i ≤ scale i)
    (onMark : ∀ i < steps, ∀ w, (rules i).event (test i) w →
      score (i + 1) ((rules (i + 1)).read w) = score i ((rules i).read w) + 1)
    (onMiss : ∀ i < steps, ∀ w, ¬(rules i).event (test i) w →
      score (i + 1) ((rules (i + 1)).read w) = score i ((rules i).read w))
    (localBound : ∀ i < steps, ∀ state,
      scale i * count (test i state) ≤ marked i * Nat.card α ^ (rules i).width state) :
    (∏ i ∈ Finset.range steps, scale i) * count (fun w => 0 < rank w steps) ≤
      tailWeight scale marked steps (steps + 1 - initialRank) * Nat.card (Words α total) := by
  let tailEvent (w : Words α total) := steps + 1 - initialRank ≤ score steps ((rules steps).read w)
  let toTail (w : {w // 0 < rank w steps}) : Subtype tailEvent :=
    ⟨w.val, terminal_rank_requires_marks (rank w.val) (fun i => score i ((rules i).read w.val))
      (fun i => (rules i).event (test i) w.val) steps initialRank (rankBound w.val) (initial w.val)
      (fun i hi => nonincreasing i hi w.val) (fun i hi => strictOnMiss i hi w.val)
      (fun i hi => onMark i hi w.val) (fun i hi => onMiss i hi w.val) w.property⟩
  have injective : Function.Injective toTail := by
    intro a b same
    exact Subtype.ext (congrArg (fun w : Subtype tailEvent => w.val) same)
  exact (Nat.mul_le_mul_left _ (Nat.card_le_card_of_injective toTail injective)).trans
    (prefix_tail_budget rules score test scale marked steps initial allocated onMark onMiss localBound _)

/-- Combine two finite risk bounds on the same space, allowing different
denominators and overlap between the two events. -/
theorem two_event_power_bound [Finite Ω] (first second : Ω → Prop)
    (firstScale secondScale firstBudget secondBudget bits : Nat)
    (firstPositive : 0 < firstScale) (secondPositive : 0 < secondScale)
    (firstBound : firstScale * count first ≤ firstBudget * Nat.card Ω)
    (secondBound : secondScale * count second ≤ secondBudget * Nat.card Ω)
    (allocated : (2 : Nat) ^ bits * (firstBudget * secondScale + secondBudget * firstScale) ≤
      firstScale * secondScale) :
    (2 : Nat) ^ bits * count (fun w => first w ∨ second w) ≤ Nat.card Ω := by
  have union : count (fun w => first w ∨ second w) ≤ count first + count second := by
    classical
    let : Fintype (Subtype first) := Fintype.ofFinite _
    let : Fintype (Subtype second) := Fintype.ofFinite _
    unfold count
    rw [← Nat.card_sum]
    exact Nat.card_le_card_of_injective _ (subtypeOrLeftEmbedding first second).injective
  have common :
      (firstScale * secondScale) * count (fun w => first w ∨ second w) ≤
        (firstBudget * secondScale + secondBudget * firstScale) * Nat.card Ω := by
    calc
      _ ≤ (firstScale * secondScale) * (count first + count second) := Nat.mul_le_mul_left _ union
      _ = secondScale * (firstScale * count first) + firstScale * (secondScale * count second) := by
        rw [Nat.mul_add]
        ac_rfl
      _ ≤ secondScale * (firstBudget * Nat.card Ω) + firstScale * (secondBudget * Nat.card Ω) :=
        Nat.add_le_add (Nat.mul_le_mul_left _ firstBound) (Nat.mul_le_mul_left _ secondBound)
      _ = _ := by
        rw [Nat.add_mul]
        ac_rfl
  apply le_of_mul_le_mul_right _ (Nat.mul_pos firstPositive secondPositive)
  calc
    _ = (2 : Nat) ^ bits * ((firstScale * secondScale) * count (fun w => first w ∨ second w)) := by
      ac_rfl
    _ ≤ (2 : Nat) ^ bits * ((firstBudget * secondScale + secondBudget * firstScale) * Nat.card Ω) :=
      Nat.mul_le_mul_left _ common
    _ ≤ _ := by
      rw [← Nat.mul_assoc, Nat.mul_comm (Nat.card Ω)]
      exact Nat.mul_le_mul_right _ allocated

end Cryptopals.FinitePrefixTailBudget
