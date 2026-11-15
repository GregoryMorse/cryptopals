import CollisionRequestDiamond

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionRequestExpandable

open CollisionJouxController
open CollisionRequestDiamond (Context)

variable {State : Type}

def buildContext (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State) :
    Nat → Nat → Nat → State → Nat → Option (Context State)
  | 0, _, _, _, _ => none
  | remaining + 1, level, task, state, wanted =>
      let right := Joux.iterate compress state (CollisionExpandableController.dummy remaining level)
      if wanted = task then some ⟨task, [], state, right⟩
      else match (choose task [] state right).outcome with
        | none => none
        | some triple => buildContext compress choose remaining (level + 1) (task + 1) triple.2.2 wanted

theorem context_bounds (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (levels level task : Nat) (initial : State) (wanted : Nat) (context : Context State)
    (found : buildContext compress choose levels level task initial wanted = some context) :
    context.task = wanted ∧ task ≤ wanted ∧ wanted < task + levels ∧ context.seen = [] := by
  induction levels generalizing level task initial with
  | zero => simp [buildContext] at found
  | succ levels ih =>
      by_cases same : wanted = task
      · simp only [buildContext, ite_eq_left same, Option.some.injEq] at found
        subst context
        exact ⟨same.symm, by omega, by omega, rfl⟩
      · cases hit : (choose task [] initial
          (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))).outcome with
        | none => simp [buildContext, same, hit] at found
        | some triple =>
            have later : buildContext compress choose levels (level + 1) (task + 1) triple.2.2 wanted = some context := by
              simpa only [buildContext, ite_eq_right same, hit] using found
            obtain ⟨tag, lower, upper, seen⟩ := ih (level + 1) (task + 1) triple.2.2 later
            exact ⟨tag, by omega, by omega, seen⟩

theorem failure_context (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (levels level task : Nat) (initial : State)
    (failed : (CollisionRetryExpandable.build compress choose levels level task initial).outcome = none) :
    ∃ wanted context, buildContext compress choose levels level task initial wanted = some context ∧
      (choose context.task context.seen context.left context.right).outcome = none := by
  induction levels generalizing level task initial with
  | zero => simp [CollisionRetryExpandable.build] at failed
  | succ levels ih =>
      cases hit : (choose task [] initial
          (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))).outcome with
      | none =>
          exact ⟨task, ⟨task, [], initial, _⟩, by simp [buildContext, Joux.iterate], hit⟩
      | some triple =>
          have later : (CollisionRetryExpandable.build compress choose levels (level + 1) (task + 1) triple.2.2).outcome = none := by
            simpa [CollisionRetryExpandable.build, hit] using failed
          obtain ⟨wanted, context, found, empty⟩ := ih (level + 1) (task + 1) triple.2.2 later
          have bounds := context_bounds compress choose levels (level + 1) (task + 1) triple.2.2 wanted context found
          exact ⟨wanted, context, by
            simpa only [buildContext, ite_eq_right (show wanted ≠ task by omega), hit] using found, empty⟩

theorem context_failed (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (levels level task : Nat) (initial : State) (wanted : Nat) (context : Context State)
    (found : buildContext compress choose levels level task initial wanted = some context)
    (empty : (choose context.task context.seen context.left context.right).outcome = none) :
    (CollisionRetryExpandable.build compress choose levels level task initial).outcome = none := by
  induction levels generalizing level task initial with
  | zero => simp [buildContext] at found
  | succ levels ih =>
      by_cases same : wanted = task
      · simp only [buildContext, ite_eq_left same, Option.some.injEq] at found
        subst context
        simp only [CollisionRetryExpandable.build, empty]
      · cases hit : (choose task [] initial
          (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))).outcome with
        | none => simp [CollisionRetryExpandable.build, hit]
        | some triple =>
            have later : buildContext compress choose levels (level + 1) (task + 1) triple.2.2 wanted = some context := by
              simpa only [buildContext, ite_eq_right same, hit] using found
            have failed := ih (level + 1) (task + 1) triple.2.2 later
            simpa [CollisionRetryExpandable.build, hit] using failed

theorem failure_iff (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (levels level task : Nat) (initial : State) :
    (CollisionRetryExpandable.build compress choose levels level task initial).outcome = none ↔
      ∃ wanted context, buildContext compress choose levels level task initial wanted = some context ∧
        (choose context.task context.seen context.left context.right).outcome = none :=
  ⟨failure_context compress choose levels level task initial,
    fun ⟨wanted, context, found, empty⟩ => context_failed compress choose levels level task initial wanted context found empty⟩

def actualContext (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (wanted : Nat) : Option (Context (Fin population)) :=
  buildContext compress (CollisionRetryDiamond.scopedChoice population 23 compress 16 144) levels 0 0 initial wanted

theorem actual_context_bounds (population : Nat) (compress : Fin population → Block → Fin population)
    (levels : Nat) (levelsBound : levels ≤ 12) (initial : Fin population) (wanted : Nat)
    (context : Context (Fin population)) (found : actualContext population compress levels initial wanted = some context) :
    context.task = wanted ∧ wanted < 12 ∧ context.seen.toFinset.card ≤ 511 := by
  obtain ⟨tag, _, upper, seen⟩ := context_bounds compress _ levels 0 0 initial wanted context found
  exact ⟨tag, by omega, by simp [seen]⟩

def observedTape (population : Nat) (compress : Fin population → Block → Fin population)
    (context : Context (Fin population)) : Fin 23 → CollisionRetryProbability.Sample population :=
  fun attempt => CollisionReliabilityController.counterDraw population 23 context.task attempt.val compress
    context.left context.right 16 144

theorem actual_choice_failure_iff (population : Nat) (compress : Fin population → Block → Fin population)
    (context : Context (Fin population)) :
    (CollisionRetryDiamond.scopedChoice population 23 compress 16 144 context.task context.seen context.left context.right).outcome = none ↔
      CollisionRequestDiamond.badTape population context (observedTape population compress context) = true := by
  rw [CollisionRetryDiamond.scoped_choice_failure_iff]
  simp only [CollisionRequestDiamond.badTape, Option.isNone_iff_eq_none, CollisionRetryProbability.tape_retry_failure_iff]
  constructor
  · intro failed attempt
    exact failed attempt.val attempt.isLt
  · intro failed attempt within
    exact failed ⟨attempt, within⟩

variable {Universe : Type} [Fintype Universe]

def requestEvent (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (wanted : Nat) : Finset Universe :=
  CollisionRequestProtocol.requestEvent (fun sample => actualContext population (compress sample) levels initial wanted)
    (fun _ => Fin 23 → CollisionRetryProbability.Sample population)
    (fun context sample => observedTape population (compress sample) context) (CollisionRequestDiamond.badTape population)

theorem request_event_iff (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) (wanted : Nat) (sample : Universe) :
    sample ∈ requestEvent population compress levels initial wanted ↔
      ∃ context, actualContext population (compress sample) levels initial wanted = some context ∧
        (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 16 144
          context.task context.seen context.left context.right).outcome = none := by
  constructor
  · intro member
    cases reached : actualContext population (compress sample) levels initial wanted with
    | none => simp [requestEvent, CollisionRequestProtocol.requestEvent, reached] at member
    | some context =>
        have bad : CollisionRequestDiamond.badTape population context (observedTape population (compress sample) context) = true := by
          simpa [requestEvent, CollisionRequestProtocol.requestEvent, reached] using member
        exact ⟨context, rfl, (actual_choice_failure_iff population (compress sample) context).mpr bad⟩
  · rintro ⟨context, reached, empty⟩
    have bad := (actual_choice_failure_iff population (compress sample) context).mp empty
    simpa [requestEvent, CollisionRequestProtocol.requestEvent, reached] using bad

theorem source_request_bound (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat) (levelsBound : levels ≤ 12)
    (initial : Fin population) (wanted : Nat) (Rest : Context (Fin population) → Type) [∀ context, Fintype (Rest context)]
    (law : ∀ context, {sample : Universe // actualContext population (compress sample) levels initial wanted = some context} ≃
      ((Fin 23 → CollisionRetryProbability.Sample population) × Rest context))
    (coordinates : ∀ context sample, (law context sample).1 = observedTape population (compress sample.val) context) :
    (requestEvent population compress levels initial wanted).card * 2 ^ 138 ≤ Fintype.card Universe := by
  apply CollisionRequestProtocol.request_event_bound
    (fun sample => actualContext population (compress sample) levels initial wanted)
    (fun _ => Fin 23 → CollisionRetryProbability.Sample population) Rest
    (fun context sample => observedTape population (compress sample) context) (CollisionRequestDiamond.badTape population)
    law coordinates (2 ^ 138)
  intro context reached
  obtain ⟨sample, found⟩ := CollisionRequestDiamond.reached_witness _ context reached
  have bounds := actual_context_bounds population (compress sample) levels levelsBound initial wanted context found
  exact CollisionRequestDiamond.local_tape_bound population sourceSize context bounds.2.2

def buildFailure (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) : Finset Universe :=
  Finset.univ.filter (fun sample => (CollisionRetryExpandable.build (compress sample)
    (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 16 144) levels 0 0 initial).outcome.isNone)

set_option maxRecDepth 4096 in
theorem build_failure_covered [DecidableEq Universe] (population : Nat)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat) (levelsBound : levels ≤ 12)
    (initial : Fin population) :
    buildFailure population compress levels initial ⊆ (Finset.univ : Finset (Fin 1023)).biUnion
      (fun wanted => requestEvent population compress levels initial wanted.val) := by
  intro sample member
  have failed : (CollisionRetryExpandable.build (compress sample)
      (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 16 144) levels 0 0 initial).outcome = none := by
    simpa only [buildFailure, Finset.mem_filter, Finset.mem_univ, true_and, Option.isNone_iff_eq_none] using member
  obtain ⟨wanted, context, reached, empty⟩ := failure_context (compress sample) _ levels 0 0 initial failed
  have bounds := actual_context_bounds population (compress sample) levels levelsBound initial wanted context reached
  exact Finset.mem_biUnion.mpr ⟨⟨wanted, by omega⟩, Finset.mem_univ _,
    (request_event_iff population compress levels initial wanted sample).mpr ⟨context, reached, empty⟩⟩

structure FreshModel (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (levels : Nat) (initial : Fin population) where
  Rest : Fin 1023 → Context (Fin population) → Type
  finite : ∀ wanted context, Fintype (Rest wanted context)
  split : ∀ wanted context,
    {sample : Universe // actualContext population (compress sample) levels initial wanted.val = some context} ≃
      ((Fin 23 → CollisionRetryProbability.Sample population) × Rest wanted context)
  coordinates : ∀ wanted context sample, (split wanted context sample).1 = observedTape population (compress sample.val) context

theorem model_request_bound (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat) (levelsBound : levels ≤ 12)
    (initial : Fin population) (model : FreshModel population compress levels initial) (wanted : Fin 1023) :
    (requestEvent population compress levels initial wanted.val).card * 2 ^ 138 ≤ Fintype.card Universe := by
  let : ∀ context, Fintype (model.Rest wanted context) := model.finite wanted
  exact source_request_bound population sourceSize compress levels levelsBound initial wanted.val
    (model.Rest wanted) (model.split wanted) (model.coordinates wanted)

set_option maxRecDepth 4096 in
theorem build_failure_bound [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (levels : Nat) (levelsBound : levels ≤ 12)
    (initial : Fin population) (model : FreshModel population compress levels initial) :
    (buildFailure population compress levels initial).card * 2 ^ 138 ≤ 1023 * Fintype.card Universe := by
  have covered := build_failure_covered population compress levels levelsBound initial
  calc
    _ ≤ ((Finset.univ : Finset (Fin 1023)).biUnion
        (fun wanted => requestEvent population compress levels initial wanted.val)).card * 2 ^ 138 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card covered)
    _ ≤ (∑ wanted : Fin 1023, (requestEvent population compress levels initial wanted.val).card) * 2 ^ 138 :=
      Nat.mul_le_mul_right _ Finset.card_biUnion_le
    _ = ∑ wanted : Fin 1023, (requestEvent population compress levels initial wanted.val).card * 2 ^ 138 := Finset.sum_mul _ _ _
    _ ≤ ∑ _wanted : Fin 1023, Fintype.card Universe := by
      apply Finset.sum_le_sum
      intro wanted _
      exact model_request_bound population sourceSize compress levels levelsBound initial model wanted
    _ = _ := by simp

end Cryptopals.CollisionRequestExpandable
