import FiniteCappedSamplerCounts
import UniformBelowSchedule
import Mathlib.Data.Nat.Log
import Mathlib.Data.Fin.SuccPred

set_option autoImplicit false

/-! Exact counts for a finite sequence of capped requests whose bounds and
caps can depend on earlier reports. Every request uses the unconsumed suffix
of the same stream. -/
namespace Cryptopals.UniformBelowAdaptive

open FiniteStoppedWindow UniformBelowSource UniformBelowStoppedWindow
open FinitePrefixBudget FiniteCappedSamplerCounts
open UniformBelowSchedule (Request Run)
open scoped BigOperators

variable {α : Type*} {total : Nat}

def nextSample (choose : List Sample → Request) (words : List Nat) (prior : Run) : Sample :=
  let request := choose prior.outputs
  capped request.bound request.attempts (words.drop prior.used)

/-- The output list is newest first, including when it is passed to `choose`. -/
def run (choose : List Sample → Request) (words : List Nat) : Nat → Run
  | 0 => ⟨[], 0⟩
  | steps + 1 =>
    let prior := run choose words steps
    let next := nextSample choose words prior
    ⟨next :: prior.outputs, prior.used + next.used⟩

theorem used_le_budget (choose : List Sample → Request) (words : List Nat) (steps maximum : Nat)
    (bounded : ∀ prior, (choose prior).attempts ≤ maximum) :
    (run choose words steps).used ≤ steps * maximum := by
  induction steps with
  | zero => simp [run]
  | succ steps ih =>
    let prior := run choose words steps
    let request := choose prior.outputs
    have nextFits : (nextSample choose words prior).used ≤ maximum :=
      (capped_words_le request.bound request.attempts _).trans (bounded prior.outputs)
    change prior.used + (nextSample choose words prior).used ≤ (steps + 1) * maximum
    rw [Nat.succ_mul]
    exact Nat.add_le_add ih nextFits

theorem run_prefix_determines (choose : List Sample → Request) (original changed : List Nat) (steps : Nat)
    (sameLength : changed.length = original.length)
    (samePrefix : changed.take (run choose original steps).used = original.take (run choose original steps).used) :
    run choose changed steps = run choose original steps := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
    let prior := run choose original steps
    let request := choose prior.outputs
    let next := nextSample choose original prior
    change changed.take (prior.used + next.used) = original.take (prior.used + next.used) at samePrefix
    have priorPrefix : changed.take prior.used = original.take prior.used := by
      simpa only [List.take_take, Nat.min_eq_left (Nat.le_add_right _ _)] using
        congrArg (List.take prior.used) samePrefix
    have samePrior := ih priorPrefix
    have tailPrefix : (changed.drop prior.used).take next.used = (original.drop prior.used).take next.used := by
      rw [List.take_drop, List.take_drop, samePrefix]
    have tailLength : (changed.drop prior.used).length = (original.drop prior.used).length := by
      simp only [List.length_drop, sameLength]
    have sameNext : nextSample choose changed prior = next :=
      capped_prefix_determines request.bound request.attempts _ _ tailLength tailPrefix
    simp only [run, samePrior]
    change Run.mk (nextSample choose changed prior :: prior.outputs)
      (prior.used + (nextSample choose changed prior).used) = ⟨next :: prior.outputs, prior.used + next.used⟩
    rw [sameNext]

def runWords (encode : α → Nat) (choose : List Sample → Request) (steps : Nat)
    (words : Words α total) : Run :=
  run choose (List.ofFn fun i => encode (words i)) steps

theorem run_words_prefix_determines (encode : α → Nat) (choose : List Sample → Request) (steps : Nat)
    (original changed : Words α total)
    (agrees : ∀ i : Fin total, i.val < (runWords encode choose steps original).used → changed i = original i) :
    runWords encode choose steps changed = runWords encode choose steps original := by
  unfold runWords
  apply run_prefix_determines
  · simp only [List.length_ofFn]
  · apply List.ext_getElem
    · simp only [List.length_take, List.length_ofFn]
    · intro i inside _
      have before := inside.trans_le (List.length_take_le _ _)
      simp only [List.getElem_take, List.getElem_ofFn]
      exact congrArg encode (agrees _ before)

abbrev Reached (encode : α → Nat) (choose : List Sample → Request) (steps total : Nat) :=
  {prior : Run // ∃ words : Words α total, runWords encode choose steps words = prior}

def reached (encode : α → Nat) (choose : List Sample → Request) (steps : Nat) (words : Words α total) :
    Reached encode choose steps total :=
  ⟨runWords encode choose steps words, words, rfl⟩

noncomputable instance [Finite α] (encode : α → Nat) (choose : List Sample → Request) (steps total : Nat) :
    Fintype (Reached encode choose steps total) := by
  have onto : Function.Surjective (reached (total := total) encode choose steps) := by
    rintro ⟨prior, words, rfl⟩
    exact ⟨words, rfl⟩
  let : Finite (Reached encode choose steps total) := Finite.of_surjective _ onto
  exact Fintype.ofFinite _

def nextRule (encode : α → Nat) (choose : List Sample → Request) (steps maximum : Nat)
    (bounded : ∀ prior, (choose prior).attempts ≤ maximum) (available : (steps + 1) * maximum ≤ total) :
    Rule α total (Reached encode choose steps total) where
  read := reached encode choose steps
  start prior := prior.val.used
  width prior := (choose prior.val.outputs).attempts
  fits prior := by
    obtain ⟨prior, words, rfl⟩ := prior
    apply Nat.le_trans _ available
    rw [Nat.succ_mul]
    exact Nat.add_le_add (used_le_budget choose _ steps maximum bounded) (bounded _)
  determined before after agrees := Subtype.ext
    (run_words_prefix_determines encode choose steps before after agrees)

private theorem window_words (encode : α → Nat) (words : Words α total) (start width : Nat)
    (fits : start + width ≤ total) :
    ((List.ofFn fun i => encode (words i)).drop start).take width =
      List.ofFn (fun i => encode (window words start fits i)) := by
  apply List.ext_getElem
  · simp only [List.length_ofFn, List.length_take, List.length_drop,
      Nat.min_eq_left (by omega : width ≤ total - start)]
  · intro i _ _
    simp only [List.getElem_take, List.getElem_drop, List.getElem_ofFn, window]

theorem next_window (encode : α → Nat) (choose : List Sample → Request) (steps maximum : Nat)
    (bounded : ∀ prior, (choose prior).attempts ≤ maximum) (available : (steps + 1) * maximum ≤ total)
    (words : Words α total) :
    let rule := nextRule encode choose steps maximum bounded available
    let prior := rule.read words
    let request := choose prior.val.outputs
    nextSample choose (List.ofFn fun i => encode (words i)) prior.val =
      sampleWords encode request.bound request.attempts (rule.block prior words) := by
  let rule := nextRule encode choose steps maximum bounded available
  let prior := rule.read words
  let request := choose prior.val.outputs
  let block := List.ofFn fun i => encode (rule.block prior words i)
  change sample request.bound
    (((List.ofFn fun i => encode (words i)).drop (rule.start prior)).take request.attempts) =
      sample request.bound (block.take request.attempts)
  have full : block.length = request.attempts := List.length_ofFn
  rw [window_words encode words (rule.start prior) request.attempts (rule.fits prior),
    List.take_of_length_le full.le]
  rfl

def exhausted (choose : List Sample → Request) (words : List Nat) (steps : Nat) : Prop :=
  ∃ report ∈ (run choose words steps).outputs, report.answer = none

theorem exhausted_iff_step (choose : List Sample → Request) (words : List Nat) (steps : Nat) :
    exhausted choose words steps ↔ ∃ i : Fin steps,
      (nextSample choose words (run choose words i.val)).answer = none := by
  induction steps with
  | zero => simp [exhausted, run]
  | succ steps ih =>
    rw [Fin.exists_fin_succ']
    change (∃ report ∈ (nextSample choose words (run choose words steps) :: (run choose words steps).outputs),
      report.answer = none) ↔
        (∃ i : Fin steps, (nextSample choose words (run choose words i.val)).answer = none) ∨
          (nextSample choose words (run choose words steps)).answer = none
    rw [← ih]
    constructor
    · rintro ⟨report, member, absent⟩
      rcases List.mem_cons.mp member with same | older
      · exact Or.inr (same ▸ absent)
      · exact Or.inl ⟨report, older, absent⟩
    · rintro (⟨report, member, absent⟩ | absent)
      · exact ⟨report, List.mem_cons_of_mem _ member, absent⟩
      · exact ⟨_, List.mem_cons_self, absent⟩

private def exhaustionTest (encode : α → Nat) (choose : List Sample → Request) (prior : Run)
    (words : Words α (choose prior.outputs).attempts) : Prop :=
  (sampleWords encode (choose prior.outputs).bound (choose prior.outputs).attempts words).answer = none

private theorem local_exhaustion_count [Finite α] (encode : α → Nat) (choose : List Sample → Request)
    (prior : Run) :
    count (exhaustionTest encode choose prior) =
      rejects encode (choose prior.outputs).bound ^ (choose prior.outputs).attempts := by
  change count (fun words : Words α (choose prior.outputs).attempts =>
    (sampleWords encode (choose prior.outputs).bound (choose prior.outputs).attempts words).answer = none) = _
  simpa only [Nat.min_self, Nat.sub_self, pow_zero, mul_one] using
    exhaustion_count encode (choose prior.outputs).bound (choose prior.outputs).attempts (choose prior.outputs).attempts

theorem conditional_event_count (encode : α → Nat) (choose : List Sample → Request)
    (steps maximum : Nat) (bounded : ∀ prior, (choose prior).attempts ≤ maximum)
    (available : (steps + 1) * maximum ≤ total) (prior : Reached encode choose steps total)
    (event : Sample → Prop) :
    let request := choose prior.val.outputs
    count (fun w => reached encode choose steps w = prior ∧
      event (nextSample choose (List.ofFn fun i => encode (w i)) prior.val)) *
        Nat.card α ^ request.attempts =
      count (fun w => reached encode choose steps w = prior) *
        count (fun block : Words α request.attempts => event (sampleWords encode request.bound request.attempts block)) := by
  let rule := nextRule encode choose steps maximum bounded available
  let test (state : Reached encode choose steps total) (block : Words α (rule.width state)) :=
    let request := choose state.val.outputs
    event (sampleWords encode request.bound request.attempts block)
  have observed (w : Words α total) :
      event (nextSample choose (List.ofFn fun i => encode (w i)) (rule.read w).val) ↔
        rule.event test w := by
    rw [next_window encode choose steps maximum bounded available w]
    rfl
  have same (w : Words α total) :
      (reached encode choose steps w = prior ∧
        event (nextSample choose (List.ofFn fun i => encode (w i)) prior.val)) ↔
        (rule.read w = prior ∧ rule.event test w) := by
    change (rule.read w = prior ∧ _) ↔ _
    rw [← observed w]
    constructor
    · rintro ⟨h, accepted⟩
      exact ⟨h, h.symm ▸ accepted⟩
    · rintro ⟨h, accepted⟩
      exact ⟨h, h ▸ accepted⟩
  have sameCount := Nat.card_congr (Equiv.subtypeEquivRight same)
  change count _ = count _ at sameCount
  rw [sameCount]
  exact state_count rule test prior

theorem conditional_report_count [Finite α] (encode : α → Nat) (choose : List Sample → Request)
    (steps maximum : Nat) (bounded : ∀ prior, (choose prior).attempts ≤ maximum)
    (available : (steps + 1) * maximum ≤ total) (prior : Reached encode choose steps total) (report : Sample) :
    let request := choose prior.val.outputs
    count (fun w => reached encode choose steps w = prior ∧
      nextSample choose (List.ofFn fun i => encode (w i)) prior.val = report) * Nat.card α ^ request.attempts =
      count (fun w => reached encode choose steps w = prior) *
        reportCount encode request.bound request.attempts request.attempts report := by
  let request := choose prior.val.outputs
  exact (conditional_event_count encode choose steps maximum bounded available prior (· = report)).trans
    (congrArg (fun n => count (fun w => reached encode choose steps w = prior) * n)
      (exact_report_count encode request.bound request.attempts request.attempts report))

theorem exhaustion_state_count [Finite α] (encode : α → Nat) (choose : List Sample → Request)
    (steps maximum : Nat) (bounded : ∀ prior, (choose prior).attempts ≤ maximum)
    (available : (steps + 1) * maximum ≤ total) (prior : Reached encode choose steps total) :
    let request := choose prior.val.outputs
    count (fun w => reached encode choose steps w = prior ∧
      (nextSample choose (List.ofFn fun i => encode (w i)) prior.val).answer = none) *
        Nat.card α ^ request.attempts =
      count (fun w => reached encode choose steps w = prior) * rejects encode request.bound ^ request.attempts := by
  exact (conditional_event_count encode choose steps maximum bounded available prior (fun s => s.answer = none)).trans
    (congrArg (fun n => count (fun w => reached encode choose steps w = prior) * n)
      (local_exhaustion_count encode choose prior.val))

theorem exhaustion_power_bound [Finite α] [Nonempty α] (encode : α → Nat)
    (choose : List Sample → Request) (steps maximum scale bits : Nat)
    (bounded : ∀ prior, (choose prior).attempts ≤ maximum) (available : steps * maximum ≤ total)
    (budget : Fin steps → Nat) (positive : 0 < scale)
    (localBound : ∀ i : Fin steps, ∀ prior : Reached encode choose i.val total,
      let request := choose prior.val.outputs
      scale * rejects encode request.bound ^ request.attempts ≤ budget i * Nat.card α ^ request.attempts)
    (allocated : (2 : Nat) ^ bits * (∑ i, budget i) ≤ scale) :
    (2 : Nat) ^ bits * count (fun w : Words α total =>
      exhausted choose (List.ofFn fun i => encode (w i)) steps) ≤ Nat.card (Words α total) := by
  have fits (i : Fin steps) : (i.val + 1) * maximum ≤ total :=
    (Nat.mul_le_mul_right maximum i.isLt).trans available
  let rule (i : Fin steps) := nextRule encode choose i.val maximum bounded (fits i)
  let test (i : Fin steps) (state : Reached encode choose i.val total) :=
    exhaustionTest encode choose state.val
  have localCounts (i : Fin steps) (prior : Reached encode choose i.val total) :
      scale * count (test i prior) ≤ budget i * Nat.card α ^ (rule i).width prior := by
    change scale * count (exhaustionTest encode choose prior.val) ≤ _
    rw [local_exhaustion_count]
    exact localBound i prior
  have bound := prefix_union_power_bound rule test scale bits budget positive localCounts allocated
  have same (w : Words α total) : exhausted choose (List.ofFn fun i => encode (w i)) steps ↔
      ∃ i : Fin steps, (rule i).event (test i) w := by
    rw [exhausted_iff_step]
    apply exists_congr
    intro i
    change (nextSample choose (List.ofFn fun i => encode (w i)) ((rule i).read w).val).answer = none ↔ _
    rw [next_window encode choose i.val maximum bounded (fits i) w]
    rfl
  have sameCount := Nat.card_congr (Equiv.subtypeEquivRight same)
  change count _ = count _ at sameCount
  rwa [sameCount]

/-- At least half the alphabet is accepted at each request. A ceiling-log
allowance for the number of requests yields the requested whole-run budget. -/
theorem half_acceptance_power_bound [Finite α] [Nonempty α] (encode : α → Nat)
    (choose : List Sample → Request) (steps maximum bits : Nat)
    (bounded : ∀ prior, (choose prior).attempts ≤ maximum) (available : steps * maximum ≤ total)
    (localBound : ∀ i : Fin steps, ∀ prior : Reached encode choose i.val total,
      let request := choose prior.val.outputs
      2 * rejects encode request.bound ≤ Nat.card α ∧ bits + Nat.clog 2 steps ≤ request.attempts) :
    (2 : Nat) ^ bits * count (fun w : Words α total =>
      exhausted choose (List.ofFn fun i => encode (w i)) steps) ≤ Nat.card (Words α total) := by
  let localBits := bits + Nat.clog 2 steps
  refine exhaustion_power_bound encode choose steps maximum (2 ^ localBits) bits bounded available
    (fun _ => 1) (pow_pos (by decide) _) ?_ ?_
  · intro i prior
    obtain ⟨half, enough⟩ := localBound i prior
    let request := choose prior.val.outputs
    change (2 : Nat) ^ localBits * rejects encode request.bound ^ request.attempts ≤ 1 * Nat.card α ^ request.attempts
    have perStep := Nat.pow_le_pow_left half request.attempts
    rw [mul_pow] at perStep
    rw [one_mul]
    exact (Nat.mul_le_mul_right _ (Nat.pow_le_pow_right (by decide) enough)).trans perStep
  · rw [Finset.sum_const, Finset.card_univ, Fintype.card_fin, nsmul_eq_mul, Nat.mul_one]
    change (2 : Nat) ^ bits * steps ≤ 2 ^ (bits + Nat.clog 2 steps)
    rw [Nat.pow_add]
    exact Nat.mul_le_mul_left _ (Nat.le_pow_clog (by decide) steps)

end Cryptopals.UniformBelowAdaptive
