import FiniteIntervalSweep

set_option autoImplicit false

/-! Finite interval sweeps driven by certified generators. The executable
route keeps one cached head per input and pulls only the selected generator.
Only the specification uses the corresponding finite lists. -/
namespace Cryptopals.FiniteIntervalSupply

open FiniteIntervalIntersection FiniteIntervalSweep

abbrev Cache (σ : Type*) := Option (Interval × σ)
abbrev Pull (σ : Type*) := σ → Cache σ

def view {σ : Type*} (expand : σ → List Interval) : Cache σ → List Interval
  | none => []
  | some (head, state) => head :: expand state

def Follows {σ : Type*} (pull : Pull σ) (expand : σ → List Interval) : Prop :=
  ∀ state, view expand (pull state) = expand state

private def advance {σ : Type*} (pull : Pull σ) : Cache σ → Cache σ
  | none => none
  | some (_, state) => pull state

theorem view_advance {σ : Type*} (pull : Pull σ) (expand : σ → List Interval)
    (follows : Follows pull expand) (cache : Cache σ) :
    view expand (advance pull cache) = (view expand cache).tail := by
  cases cache with
  | none => rfl
  | some pair =>
    obtain ⟨_, state⟩ := pair
    exact follows state

structure Choice where
  window : Interval
  index : Nat

structure HeadRead where
  choice : Option Choice
  visits : Nat

private def combine (head : Interval) (prior : Choice) : Choice :=
  if head.2 ≤ prior.window.2 then
    ⟨(max head.1 prior.window.1, head.2), 0⟩
  else
    ⟨(max head.1 prior.window.1, prior.window.2), prior.index + 1⟩

def choose {σ : Type*} : List (Cache σ) → HeadRead
  | [] => ⟨none, 0⟩
  | none :: _ => ⟨none, 1⟩
  | [some (head, _)] => ⟨some ⟨head, 0⟩, 1⟩
  | some (head, _) :: next :: rest =>
    let read := choose (next :: rest)
    ⟨read.choice.map (combine head), read.visits + 1⟩

private def eagerFront (sources : Sources) (choice : Choice) : Frontier :=
  ⟨choice.window, sources.modify choice.index List.tail⟩

structure ReadAgreement {σ : Type*} (cache : List (Cache σ)) (expand : σ → List Interval) : Prop where
  visits : (read (cache.map (view expand))).visits = (choose cache).visits
  frontier : (read (cache.map (view expand))).frontier =
    (choose cache).choice.map (eagerFront (cache.map (view expand)))
  cached : ∀ choice, (choose cache).choice = some choice →
    ∃ head state, cache[choice.index]? = some (some (head, state))

theorem choose_matches {σ : Type*} (cache : List (Cache σ)) (expand : σ → List Interval) :
    ReadAgreement cache expand := by
  induction cache with
  | nil => exact ⟨rfl, rfl, by simp [choose]⟩
  | cons current rest ih =>
    cases current with
    | none => exact ⟨rfl, rfl, by simp [choose]⟩
    | some value =>
      obtain ⟨head, state⟩ := value
      cases rest with
      | nil =>
        refine ⟨rfl, rfl, ?_⟩
        intro choice selected
        simp only [choose, Option.some.injEq] at selected
        subst choice
        exact ⟨head, state, rfl⟩
      | cons next rest =>
        have sameVisits := ih.visits
        have sameFront := ih.frontier
        constructor
        · simp only [List.map_cons, view, FiniteIntervalSweep.read, choose]
          exact congrArg (fun visits => visits + 1) sameVisits
        · cases selected : (choose (next :: rest)).choice with
          | none =>
            simp only [selected, Option.map_none] at sameFront
            simp only [List.map_cons, view, FiniteIntervalSweep.read, choose] at sameFront ⊢
            rw [sameFront, selected]
            rfl
          | some prior =>
            simp only [selected, Option.map_some] at sameFront
            simp only [List.map_cons, view, FiniteIntervalSweep.read, choose] at sameFront ⊢
            rw [sameFront, selected]
            let others := (next :: rest).map (view expand)
            change some (if head.2 ≤ prior.window.2 then
                (⟨(max head.1 prior.window.1, head.2), expand state :: others⟩ : Frontier)
              else
                ⟨(max head.1 prior.window.1, prior.window.2),
                  (head :: expand state) :: others.modify prior.index List.tail⟩) =
              some (eagerFront ((head :: expand state) :: others) (combine head prior))
            by_cases earlier : head.2 ≤ prior.window.2
            · simp [eagerFront, combine, earlier]
            · simp [eagerFront, combine, earlier]
        · intro choice selected
          cases priorChoice : (choose (next :: rest)).choice with
          | none => simp [choose, priorChoice] at selected
          | some prior =>
            simp only [choose, priorChoice, Option.map_some, Option.some.injEq] at selected
            subst choice
            by_cases earlier : head.2 ≤ prior.window.2
            · exact ⟨head, state, by simp [combine, earlier]⟩
            · obtain ⟨priorHead, priorState, present⟩ := ih.cached prior priorChoice
              exact ⟨priorHead, priorState, by simpa [combine, earlier] using present⟩

theorem map_modify_advance {σ : Type*} (pull : Pull σ) (expand : σ → List Interval)
    (follows : Follows pull expand) (cache : List (Cache σ)) (index : Nat) :
    (cache.modify index (advance pull)).map (view expand) =
      (cache.map (view expand)).modify index List.tail := by
  induction cache generalizing index with
  | nil => simp
  | cons current rest ih =>
    cases index with
    | zero => simp [view_advance pull expand follows]
    | succ index => simp [ih index]

structure ReportWithPulls where
  result : Report
  pulls : Nat

private def windowReport (window : Interval) (visits : Nat) : Report :=
  ⟨window.2 + 1 - window.1, if window.1 ≤ window.2 then some window.1 else none, 1, visits⟩

/-- The pull counter includes successful and exhausted requests. Initialization
is counted by the caller. On each successful pass exactly one cursor advances. -/
def demand {σ : Type*} (pull : Pull σ) : Nat → List (Cache σ) → Report → Nat → ReportWithPulls
  | 0, _, report, pulls => ⟨report, pulls⟩
  | fuel + 1, cache, report, pulls =>
    let pass := choose cache
    match pass.choice with
    | none => ⟨append report ⟨0, none, 0, pass.visits⟩, pulls⟩
    | some choice =>
      demand pull fuel (cache.modify choice.index (advance pull))
        (append report (windowReport choice.window pass.visits)) (pulls + 1)

theorem demand_matches {σ : Type*} (pull : Pull σ) (expand : σ → List Interval)
    (follows : Follows pull expand) (fuel : Nat) (cache : List (Cache σ)) (report : Report) (pulls : Nat) :
    let result := demand pull fuel cache report pulls
    result.result = sweep fuel (cache.map (view expand)) report ∧
      result.pulls + report.rounds = pulls + result.result.rounds := by
  induction fuel generalizing cache report pulls with
  | zero => exact ⟨rfl, rfl⟩
  | succ fuel ih =>
    have agreement := choose_matches cache expand
    cases selected : (choose cache).choice with
    | none =>
      have stop : (read (cache.map (view expand))).frontier = none := by
        rw [agreement.frontier, selected]
        rfl
      simp [demand, sweep, stop, selected, agreement.visits, append]
    | some choice =>
      have step : (read (cache.map (view expand))).frontier =
          some (eagerFront (cache.map (view expand)) choice) := by
        rw [agreement.frontier, selected]
        rfl
      let next := cache.modify choice.index (advance pull)
      let acc := append report (windowReport choice.window (choose cache).visits)
      have recursive := ih next acc (pulls + 1)
      simp only [demand, sweep, selected, step, agreement.visits]
      constructor
      · rw [recursive.1, map_modify_advance pull expand follows]
        rfl
      · have tally := recursive.2
        change (demand pull fuel next acc (pulls + 1)).pulls + report.rounds =
          pulls + (demand pull fuel next acc (pulls + 1)).result.rounds
        have rounds : acc.rounds = report.rounds + 1 := rfl
        rw [rounds] at tally
        omega

theorem length_le_quota {σ : Type*} (pull : Pull σ) (expand : σ → List Interval)
    (follows : Follows pull expand) (quota : σ → Nat)
    (decreases : ∀ {state head next}, pull state = some (head, next) → quota next < quota state)
    (state : σ) :
    (expand state).length ≤ quota state := by
  suffices bound : ∀ n state, quota state ≤ n → (expand state).length ≤ n by
    exact bound (quota state) state (Nat.le_refl _)
  intro n
  induction n with
  | zero =>
    intro state atMost
    have expansion := follows state
    cases obtained : pull state with
    | none => rw [← expansion, obtained]; exact Nat.le_refl _
    | some pair =>
      obtain ⟨head, next⟩ := pair
      have smaller := decreases obtained
      omega
  | succ n ih =>
    intro state atMost
    have expansion := follows state
    cases obtained : pull state with
    | none => simp [← expansion, obtained, view]
    | some pair =>
      obtain ⟨head, next⟩ := pair
      have smaller := decreases obtained
      have tailBound := ih next (by omega)
      rw [obtained, view] at expansion
      rw [← expansion, List.length_cons]
      omega

def quotaSum {σ : Type*} (quota : σ → Nat) (sources : List σ) : Nat :=
  (sources.map quota).sum

theorem size_le_quota_sum {σ : Type*} (pull : Pull σ) (expand : σ → List Interval)
    (follows : Follows pull expand) (quota : σ → Nat)
    (decreases : ∀ {state head next}, pull state = some (head, next) → quota next < quota state)
    (sources : List σ) :
    size (sources.map expand) ≤ quotaSum quota sources := by
  induction sources with
  | nil => exact Nat.le_refl _
  | cons state rest ih =>
    exact Nat.add_le_add (length_le_quota pull expand follows quota decreases state) ih

def solveGenerated {σ : Type*} (pull : Pull σ) (quota : σ → Nat)
    (sources : List σ) : ReportWithPulls :=
  demand pull (quotaSum quota sources) (sources.map pull) empty sources.length

structure GeneratedSpec (sources : Sources) (report : ReportWithPulls) : Prop where
  answer : Specification sources report.result
  pulls_exact : report.pulls = sources.length + report.result.rounds
  pulls_le : report.pulls ≤ sources.length + size sources

theorem solve_generated_spec {σ : Type*} (pull : Pull σ) (expand : σ → List Interval)
    (follows : Follows pull expand) (quota : σ → Nat)
    (decreases : ∀ {state head next}, pull state = some (head, next) → quota next < quota state)
    (sources : List σ) (normal : Normal (sources.map expand)) :
    GeneratedSpec (sources.map expand) (solveGenerated pull quota sources) := by
  have materialize : (sources.map pull).map (view expand) = sources.map expand := by
    simp [Function.comp_def]
    intro state _
    exact follows state
  have equality := demand_matches pull expand follows (quotaSum quota sources)
    (sources.map pull) empty sources.length
  change (solveGenerated pull quota sources).result =
      sweep (quotaSum quota sources) ((sources.map pull).map (view expand)) empty ∧
    (solveGenerated pull quota sources).pulls + 0 =
      sources.length + (solveGenerated pull quota sources).result.rounds at equality
  rw [materialize, Nat.add_zero] at equality
  have answer : Specification (sources.map expand) (solveGenerated pull quota sources).result := by
    rw [equality.1]
    exact sweep_spec (quotaSum quota sources) (sources.map expand) normal
      (size_le_quota_sum pull expand follows quota decreases sources)
  exact ⟨answer, by simpa using equality.2, by
    rw [equality.2, List.length_map]
    exact Nat.add_le_add_left answer.rounds_le _⟩

end Cryptopals.FiniteIntervalSupply
