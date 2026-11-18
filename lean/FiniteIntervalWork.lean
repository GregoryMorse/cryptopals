import FiniteIntervalSupply

set_option autoImplicit false

/-! Amortized work for the generated interval sweep. Generator charges,
head reads, and visited cursor slots are counted separately. -/
namespace Cryptopals.FiniteIntervalWork

open FiniteIntervalSweep FiniteIntervalSupply

abbrev ChargedPull (σ : Type*) := σ → Cache σ × Nat

def forget {σ : Type*} (pull : ChargedPull σ) : Pull σ :=
  fun state => (pull state).1

def reserve {σ : Type*} (potential : σ → Nat) : Cache σ → Nat
  | none => 0
  | some (_, next) => potential next

def reserves {σ : Type*} (potential : σ → Nat) (cache : List (Cache σ)) : Nat :=
  (cache.map (reserve potential)).sum

/-- A pull spends some of its input potential and can retain the remainder
in its successor. An exhausted pull still pays its reported cost. -/
def Affordable {σ : Type*} (pull : ChargedPull σ) (potential : σ → Nat) : Prop :=
  ∀ state, (pull state).2 + reserve potential (pull state).1 ≤ potential state

def prepare {σ : Type*} (pull : ChargedPull σ) : List σ → List (Cache σ) × Nat
  | [] => ([], 0)
  | state :: rest =>
    let step := pull state
    let suffix := prepare pull rest
    (step.1 :: suffix.1, step.2 + suffix.2)

theorem initialize_spec {σ : Type*} (pull : ChargedPull σ) (potential : σ → Nat)
    (budget : Affordable pull potential) (sources : List σ) :
    (prepare pull sources).1 = sources.map (forget pull) ∧
      (prepare pull sources).2 + reserves potential (prepare pull sources).1 ≤
        quotaSum potential sources := by
  induction sources with
  | nil => exact ⟨rfl, Nat.le_refl _⟩
  | cons state rest ih =>
    constructor
    · simp [prepare, forget, ih.1]
    · have head := budget state
      have tail := ih.2
      change (pull state).2 + (prepare pull rest).2 +
        (reserve potential (pull state).1 + reserves potential (prepare pull rest).1) ≤
        potential state + quotaSum potential rest
      omega

private def advance {σ : Type*} (pull : ChargedPull σ) : Cache σ → Cache σ × Nat
  | none => (none, 0)
  | some (_, state) => pull state

private def nextCache {σ : Type*} (pull : ChargedPull σ) : Cache σ → Cache σ
  | none => none
  | some (_, state) => forget pull state

private theorem advance_affordable {σ : Type*} (pull : ChargedPull σ) (potential : σ → Nat)
    (budget : Affordable pull potential) (head : Cache σ) :
    (advance pull head).2 + reserve potential (advance pull head).1 ≤ reserve potential head := by
  cases head with
  | none => exact Nat.le_refl _
  | some pair => exact budget pair.2

structure Update (σ : Type*) where
  cache : List (Cache σ)
  charged : Nat
  visits : Nat

/-- Update the selected slot in a single list traversal. -/
def update {σ : Type*} (pull : ChargedPull σ) : Nat → List (Cache σ) → Update σ
  | _, [] => ⟨[], 0, 0⟩
  | 0, head :: tail =>
    let step := advance pull head
    ⟨step.1 :: tail, step.2, 1⟩
  | index + 1, head :: tail =>
    let step := update pull index tail
    ⟨head :: step.cache, step.charged, step.visits + 1⟩

theorem update_view {σ : Type*} (pull : ChargedPull σ) (index : Nat) (cache : List (Cache σ)) :
    (update pull index cache).cache = cache.modify index (nextCache pull) := by
  induction cache generalizing index with
  | nil => cases index <;> rfl
  | cons head tail ih =>
    cases index with
    | zero =>
      change (advance pull head).1 :: tail = nextCache pull head :: tail
      cases head <;> rfl
    | succ index =>
      simp [update, ih index]

theorem update_work {σ : Type*} (pull : ChargedPull σ) (potential : σ → Nat)
    (budget : Affordable pull potential) (index : Nat) (cache : List (Cache σ)) :
    (update pull index cache).charged + reserves potential (update pull index cache).cache ≤
      reserves potential cache ∧
    (update pull index cache).cache.length = cache.length ∧
    (update pull index cache).visits ≤ cache.length := by
  induction cache generalizing index with
  | nil => cases index <;> exact ⟨Nat.le_refl _, rfl, Nat.le_refl _⟩
  | cons head tail ih =>
    cases index with
    | zero =>
      have cap := advance_affordable pull potential budget head
      refine ⟨?_, rfl, by simp [update]⟩
      change (advance pull head).2 +
          (reserve potential (advance pull head).1 + reserves potential tail) ≤
        reserve potential head + reserves potential tail
      omega
    | succ index =>
      obtain ⟨cap, width, visits⟩ := ih index
      refine ⟨?_, ?_, Nat.succ_le_succ visits⟩
      · change (update pull index tail).charged +
            (reserve potential head + reserves potential (update pull index tail).cache) ≤
          reserve potential head + reserves potential tail
        omega
      · simp [update, width]

structure WorkReport where
  answer : ReportWithPulls
  sourceWork : Nat
  updateVisits : Nat

def WorkReport.total (report : WorkReport) : Nat :=
  report.sourceWork + report.updateVisits + report.answer.result.visits

private def windowReport (window : FiniteIntervalIntersection.Interval) (visits : Nat) : Report :=
  ⟨window.2 + 1 - window.1, if window.1 ≤ window.2 then some window.1 else none, 1, visits⟩

def loop {σ : Type*} (pull : ChargedPull σ) :
    Nat → List (Cache σ) → Report → Nat → Nat → Nat → WorkReport
  | 0, _, report, pulls, work, slots => ⟨⟨report, pulls⟩, work, slots⟩
  | fuel + 1, cache, report, pulls, work, slots =>
    let pass := choose cache
    match pass.choice with
    | none => ⟨⟨append report ⟨0, none, 0, pass.visits⟩, pulls⟩, work, slots⟩
    | some choice =>
      let step := update pull choice.index cache
      loop pull fuel step.cache (append report (windowReport choice.window pass.visits))
        (pulls + 1) (work + step.charged) (slots + step.visits)

theorem loop_answer {σ : Type*} (pull : ChargedPull σ) (fuel : Nat)
    (cache : List (Cache σ)) (report : Report) (pulls work slots : Nat) :
    (loop pull fuel cache report pulls work slots).answer =
      demand (forget pull) fuel cache report pulls := by
  induction fuel generalizing cache report pulls work slots with
  | zero => rfl
  | succ fuel ih =>
    cases pick : (choose cache).choice with
    | none => simp [loop, demand, pick]
    | some choice =>
      simp only [loop, demand, pick]
      rw [ih, update_view]
      rfl

theorem loop_work {σ : Type*} (pull : ChargedPull σ) (potential : σ → Nat)
    (budget : Affordable pull potential) (fuel : Nat) (cache : List (Cache σ))
    (report : Report) (pulls work slots : Nat) :
    let result := loop pull fuel cache report pulls work slots
    result.sourceWork ≤ work + reserves potential cache ∧
      result.updateVisits + report.rounds * cache.length ≤
        slots + result.answer.result.rounds * cache.length := by
  induction fuel generalizing cache report pulls work slots with
  | zero => exact ⟨Nat.le_add_right _ _, Nat.le_refl _⟩
  | succ fuel ih =>
    cases pick : (choose cache).choice with
    | none =>
      simp only [loop, pick, append, Nat.add_zero]
      exact ⟨Nat.le_add_right _ _, Nat.le_refl _⟩
    | some choice =>
      let step := update pull choice.index cache
      let acc := append report (windowReport choice.window (choose cache).visits)
      have localBound : step.charged + reserves potential step.cache ≤ reserves potential cache ∧
          step.cache.length = cache.length ∧ step.visits ≤ cache.length :=
        update_work pull potential budget choice.index cache
      let final := loop pull fuel step.cache acc (pulls + 1) (work + step.charged) (slots + step.visits)
      have bound := ih step.cache acc (pulls + 1) (work + step.charged) (slots + step.visits)
      simp only [loop, pick]
      change final.sourceWork ≤ work + reserves potential cache ∧
        final.updateVisits + report.rounds * cache.length ≤
          slots + final.answer.result.rounds * cache.length
      constructor
      · have left : final.sourceWork ≤ work + step.charged + reserves potential step.cache := bound.1
        have right := localBound.1
        omega
      · have tally : final.updateVisits + acc.rounds * step.cache.length ≤
          slots + step.visits + final.answer.result.rounds * step.cache.length := bound.2
        have rounds : acc.rounds = report.rounds + 1 := rfl
        rw [rounds, localBound.2.1, Nat.add_mul, Nat.one_mul] at tally
        have scan := localBound.2.2
        omega

def solveWithWork {σ : Type*} (pull : ChargedPull σ) (quota : σ → Nat)
    (sources : List σ) : WorkReport :=
  let initial := prepare pull sources
  loop pull (quotaSum quota sources) initial.1 empty sources.length initial.2 0

structure WorkSpec (sources : Sources) (allowance : Nat) (report : WorkReport) : Prop where
  answer : GeneratedSpec sources report.answer
  source_le : report.sourceWork ≤ allowance
  update_le : report.updateVisits ≤ report.answer.result.rounds * sources.length
  total_le : report.total ≤ allowance + (2 * report.answer.result.rounds + 1) * sources.length

theorem solve_with_work_spec {σ : Type*} (pull : ChargedPull σ) (expand : σ → List FiniteIntervalIntersection.Interval)
    (follows : Follows (forget pull) expand) (quota potential : σ → Nat)
    (decreases : ∀ {state head next}, forget pull state = some (head, next) → quota next < quota state)
    (budget : Affordable pull potential) (sources : List σ) (normal : Normal (sources.map expand)) :
    WorkSpec (sources.map expand) (quotaSum potential sources) (solveWithWork pull quota sources) := by
  let initial := prepare pull sources
  let final := solveWithWork pull quota sources
  have initialSpec := initialize_spec pull potential budget sources
  have observed : final.answer = solveGenerated (forget pull) quota sources := by
    unfold final solveWithWork solveGenerated
    rw [loop_answer, initialSpec.1]
  have answer : GeneratedSpec (sources.map expand) final.answer := by
    rw [observed]
    exact solve_generated_spec (forget pull) expand follows quota decreases sources normal
  have width : initial.1.length = (sources.map expand).length := by
    change (prepare pull sources).1.length = _
    rw [initialSpec.1, List.length_map, List.length_map]
  have work := loop_work pull potential budget (quotaSum quota sources) initial.1 empty sources.length initial.2 0
  have sourceBound : final.sourceWork ≤ quotaSum potential sources := work.1.trans initialSpec.2
  have slotBound : final.updateVisits ≤ final.answer.result.rounds * (sources.map expand).length := by
    have slots := work.2
    change final.updateVisits + 0 * initial.1.length ≤
      0 + final.answer.result.rounds * initial.1.length at slots
    simpa only [Nat.zero_mul, Nat.add_zero, Nat.zero_add, width] using slots
  refine ⟨answer, sourceBound, slotBound, ?_⟩
  have readBound := answer.answer.visits_le
  change final.sourceWork + final.updateVisits + final.answer.result.visits ≤ _
  rw [show 2 * final.answer.result.rounds + 1 =
      final.answer.result.rounds + (final.answer.result.rounds + 1) by omega, Nat.add_mul]
  omega

theorem affordable_of_per_call {σ : Type*} (pull : ChargedPull σ) (quota : σ → Nat)
    (limit : Nat) (work : ∀ state, (pull state).2 ≤ limit)
    (decreases : ∀ {state head next}, forget pull state = some (head, next) → quota next < quota state) :
    Affordable pull (fun state => (quota state + 1) * limit) := by
  intro state
  have cap := work state
  cases obtained : (pull state).1 with
  | none =>
    rw [reserve, Nat.add_zero]
    have bound := Nat.mul_le_mul_right limit (Nat.succ_le_succ (Nat.zero_le (quota state)))
    exact cap.trans (by simpa only [Nat.one_mul] using bound)
  | some pair =>
    obtain ⟨head, next⟩ := pair
    have smaller := decreases (state := state) (head := head) (next := next) obtained
    have reserveBound := Nat.mul_le_mul_right limit (Nat.succ_le_of_lt smaller)
    rw [reserve]
    calc
      _ ≤ limit + quota state * limit := Nat.add_le_add cap reserveBound
      _ = (quota state + 1) * limit := by rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]

end Cryptopals.FiniteIntervalWork
