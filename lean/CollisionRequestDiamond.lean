import CollisionRequestProtocol

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionRequestDiamond

open CollisionJouxController CollisionDiamondMerge CollisionDiamondController

variable {State : Type}

structure Context (State : Type) where
  task : Nat
  seen : List State
  left : State
  right : State
deriving DecidableEq

def mergeContext (choose : CollisionRetryDiamond.Choice State) : List State → List State → Nat → Nat → Option (Context State)
  | [], _, _, _ => none
  | [_], _, _, _ => none
  | left :: right :: rest, seen, task, wanted =>
      if wanted = task then some ⟨task, seen, left, right⟩
      else match (choose task seen left right).outcome with
        | none => none
        | some triple => mergeContext choose rest (triple.2.2 :: seen) (task + 1) wanted

theorem merge_context_bounds (choose : CollisionRetryDiamond.Choice State) (current seen : List State)
    (task wanted : Nat) (context : Context State) (found : mergeContext choose current seen task wanted = some context) :
    context.task = wanted ∧ task ≤ wanted ∧ wanted < task + current.length / 2 ∧
      context.seen.length = seen.length + (wanted - task) := by
  induction current using List.twoStepInduction generalizing seen task with
  | nil => simp [mergeContext] at found
  | singleton state => simp [mergeContext] at found
  | cons_cons left right rest ih =>
      have count : (left :: right :: rest).length / 2 = rest.length / 2 + 1 := by simp; omega
      by_cases same : wanted = task
      · simp only [mergeContext, ite_eq_left same, Option.some.injEq] at found
        subst context
        simp only [List.length_cons]
        exact ⟨same.symm, by omega, by omega, by omega⟩
      · cases hit : (choose task seen left right).outcome with
        | none => simp [mergeContext, same, hit] at found
        | some triple =>
            have later : mergeContext choose rest (triple.2.2 :: seen) (task + 1) wanted = some context := by
              simpa only [mergeContext, ite_eq_right same, hit] using found
            obtain ⟨tag, lower, upper, length⟩ := ih (triple.2.2 :: seen) (task + 1) later
            simp only [List.length_cons] at length
            exact ⟨tag, by omega, by omega, by omega⟩

theorem merge_failure_context (choose : CollisionRetryDiamond.Choice State) (current seen : List State) (task : Nat)
    (even : current.length % 2 = 0) (failed : (CollisionRetryDiamond.merge choose current seen task).outcome = none) :
    ∃ wanted context, mergeContext choose current seen task wanted = some context ∧
      (choose context.task context.seen context.left context.right).outcome = none := by
  induction current using List.twoStepInduction generalizing seen task with
  | nil => simp [CollisionRetryDiamond.merge] at failed
  | singleton state => simp at even
  | cons_cons left right rest ih =>
      cases hit : (choose task seen left right).outcome with
      | none => exact ⟨task, ⟨task, seen, left, right⟩, by simp [mergeContext], hit⟩
      | some triple =>
          have later : (CollisionRetryDiamond.merge choose rest (triple.2.2 :: seen) (task + 1)).outcome = none := by
            simpa [CollisionRetryDiamond.merge, hit] using failed
          obtain ⟨wanted, context, found, empty⟩ := ih (triple.2.2 :: seen) (task + 1)
            (by simp only [List.length_cons] at even; omega) later
          have bounds := merge_context_bounds choose rest (triple.2.2 :: seen) (task + 1) wanted context found
          refine ⟨wanted, context, ?_, empty⟩
          simpa only [mergeContext, ite_eq_right (show wanted ≠ task by omega), hit] using found

theorem merge_context_failed (choose : CollisionRetryDiamond.Choice State) (current seen : List State)
    (task wanted : Nat) (context : Context State) (found : mergeContext choose current seen task wanted = some context)
    (empty : (choose context.task context.seen context.left context.right).outcome = none) :
    (CollisionRetryDiamond.merge choose current seen task).outcome = none := by
  induction current using List.twoStepInduction generalizing seen task with
  | nil => simp [mergeContext] at found
  | singleton state => simp [mergeContext] at found
  | cons_cons left right rest ih =>
      by_cases same : wanted = task
      · simp only [mergeContext, ite_eq_left same, Option.some.injEq] at found
        subst context
        simp only [CollisionRetryDiamond.merge, empty]
      · cases hit : (choose task seen left right).outcome with
        | none => simp [CollisionRetryDiamond.merge, hit]
        | some triple =>
            have later : mergeContext choose rest (triple.2.2 :: seen) (task + 1) wanted = some context := by
              simpa only [mergeContext, ite_eq_right same, hit] using found
            have failed := ih (triple.2.2 :: seen) (task + 1) later
            simpa [CollisionRetryDiamond.merge, hit] using failed

def buildContext (choose : CollisionRetryDiamond.Choice State) : Nat → List State → Nat → Nat → Option (Context State)
  | 0, _, _, _ => none
  | depth + 1, current, task, wanted =>
      if wanted < task + current.length / 2 then mergeContext choose current [] task wanted
      else match (CollisionRetryDiamond.merge choose current [] task).outcome with
        | none => none
        | some next => buildContext choose depth next.parents (task + current.length / 2) wanted

theorem build_context_bounds (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (depth : Nat) (depthBound : depth ≤ 10)
    (current : List State) (task wanted : Nat) (size : current.length = 2 ^ depth)
    (context : Context State) (found : buildContext choose depth current task wanted = some context) :
    context.task = wanted ∧ task ≤ wanted ∧ wanted < task + CollisionConstructionCosts.diamondMerges depth ∧
      context.seen.length ≤ 511 := by
  induction depth generalizing current task with
  | zero => simp [buildContext] at found
  | succ depth ih =>
      have half : current.length / 2 = 2 ^ depth := by rw [size, Nat.pow_succ]; omega
      have pairCount := CollisionDiamondController.merges_succ depth
      by_cases first : wanted < task + current.length / 2
      · have localContext : mergeContext choose current [] task wanted = some context := by
          simpa only [buildContext, ite_eq_left first] using found
        obtain ⟨tag, lower, upper, length⟩ := merge_context_bounds choose current [] task wanted context localContext
        have small : 2 ^ depth ≤ 512 := Nat.pow_le_pow_right (by decide) (show depth ≤ 9 by omega)
        simp only [List.length_nil, Nat.zero_add] at length
        exact ⟨tag, lower, by omega, by omega⟩
      · cases merged : (CollisionRetryDiamond.merge choose current [] task).outcome with
        | none => simp [buildContext, first, merged] at found
        | some next =>
            have valid := CollisionRetryDiamond.merge_sound compress choose sound current [] task next merged
            have nextSize : next.parents.length = 2 ^ depth := by
              have count := valid.2.2.2.1
              rw [size, Nat.pow_succ] at count
              omega
            have later : buildContext choose depth next.parents (task + current.length / 2) wanted = some context := by
              simpa only [buildContext, ite_eq_right first, merged] using found
            obtain ⟨tag, lower, upper, seenBound⟩ := ih (by omega) next.parents (task + current.length / 2) nextSize later
            exact ⟨tag, by omega, by omega, seenBound⟩

theorem build_failure_context (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (depth : Nat) (depthBound : depth ≤ 10)
    (current : List State) (task : Nat) (size : current.length = 2 ^ depth)
    (failed : (CollisionRetryDiamond.build choose depth current task).outcome = none) :
    ∃ wanted context, buildContext choose depth current task wanted = some context ∧
      (choose context.task context.seen context.left context.right).outcome = none := by
  induction depth generalizing current task with
  | zero =>
      cases current with
      | nil => simp at size
      | cons root rest =>
          have empty : rest = [] := by simpa using size
          subst rest
          simp [CollisionRetryDiamond.build] at failed
  | succ depth ih =>
      cases merged : (CollisionRetryDiamond.merge choose current [] task).outcome with
      | none =>
          have even : current.length % 2 = 0 := by rw [size, Nat.pow_succ]; omega
          obtain ⟨wanted, context, found, empty⟩ := merge_failure_context choose current [] task even merged
          have bounds := merge_context_bounds choose current [] task wanted context found
          exact ⟨wanted, context, by simpa only [buildContext, ite_eq_left bounds.2.2.1] using found, empty⟩
      | some next =>
          have valid := CollisionRetryDiamond.merge_sound compress choose sound current [] task next merged
          have nextSize : next.parents.length = 2 ^ depth := by
            have count := valid.2.2.2.1
            rw [size, Nat.pow_succ] at count
            omega
          have later : (CollisionRetryDiamond.build choose depth next.parents (task + current.length / 2)).outcome = none := by
            simpa [CollisionRetryDiamond.build, merged] using failed
          obtain ⟨wanted, context, found, empty⟩ := ih (by omega) next.parents (task + current.length / 2) nextSize later
          have bounds := build_context_bounds compress choose sound depth (by omega) next.parents
            (task + current.length / 2) wanted nextSize context found
          exact ⟨wanted, context, by
            simpa only [buildContext, ite_eq_right (show ¬wanted < task + current.length / 2 by omega), merged] using found, empty⟩

theorem build_context_failed (choose : CollisionRetryDiamond.Choice State) (depth : Nat) (current : List State)
    (task wanted : Nat) (context : Context State) (found : buildContext choose depth current task wanted = some context)
    (empty : (choose context.task context.seen context.left context.right).outcome = none) :
    (CollisionRetryDiamond.build choose depth current task).outcome = none := by
  induction depth generalizing current task with
  | zero => simp [buildContext] at found
  | succ depth ih =>
      by_cases first : wanted < task + current.length / 2
      · have localContext : mergeContext choose current [] task wanted = some context := by
          simpa only [buildContext, ite_eq_left first] using found
        have failed := merge_context_failed choose current [] task wanted context localContext empty
        simp [CollisionRetryDiamond.build, failed]
      · cases merged : (CollisionRetryDiamond.merge choose current [] task).outcome with
        | none => simp [CollisionRetryDiamond.build, merged]
        | some next =>
            have later : buildContext choose depth next.parents (task + current.length / 2) wanted = some context := by
              simpa only [buildContext, ite_eq_right first, merged] using found
            have failed := ih next.parents (task + current.length / 2) later
            simp [CollisionRetryDiamond.build, merged, failed]

theorem build_failure_iff (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (depth : Nat) (depthBound : depth ≤ 10)
    (current : List State) (task : Nat) (size : current.length = 2 ^ depth) :
    (CollisionRetryDiamond.build choose depth current task).outcome = none ↔
      ∃ wanted context, buildContext choose depth current task wanted = some context ∧
        (choose context.task context.seen context.left context.right).outcome = none :=
  ⟨build_failure_context compress choose sound depth depthBound current task size,
    fun ⟨wanted, context, found, empty⟩ => build_context_failed choose depth current task wanted context found empty⟩

def actualContext (population : Nat) (compress : Fin population → Block → Fin population)
    (depth : Nat) (leaves : List (Fin population)) (wanted : Nat) : Option (Context (Fin population)) :=
  buildContext (CollisionRetryDiamond.scopedChoice population 23 compress 32 160) depth leaves 0 wanted

theorem actual_context_bounds (population : Nat) (compress : Fin population → Block → Fin population)
    (depth : Nat) (depthBound : depth ≤ 10) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (wanted : Nat) (context : Context (Fin population)) (found : actualContext population compress depth leaves wanted = some context) :
    context.task = wanted ∧ wanted < 1023 ∧ context.seen.toFinset.card ≤ 511 := by
  obtain ⟨tag, _, upper, count⟩ := build_context_bounds compress _ (CollisionRetryDiamond.scoped_choice_sound population 23 compress 32 160)
    depth depthBound leaves 0 wanted size context found
  have powers : 2 ^ depth ≤ 1024 := Nat.pow_le_pow_right (by decide) depthBound
  have pairs := CollisionConstructionCosts.exact_diamond_pair_count depth
  exact ⟨tag, by omega, context.seen.toFinset_card_le.trans count⟩

def observedTape (population : Nat) (compress : Fin population → Block → Fin population)
    (context : Context (Fin population)) : Fin 23 → CollisionRetryProbability.Sample population :=
  fun attempt => CollisionReliabilityController.counterDraw population 23 context.task attempt.val compress
    context.left context.right 32 160

def badTape (population : Nat) (context : Context (Fin population))
    (tape : Fin 23 → CollisionRetryProbability.Sample population) : Bool :=
  (CollisionReliabilityController.retry (CollisionRetryProbability.tapeRun population context.seen.toFinset 23 tape) 23 0).outcome.isNone

theorem actual_choice_failure_iff (population : Nat) (compress : Fin population → Block → Fin population)
    (context : Context (Fin population)) :
    (CollisionRetryDiamond.scopedChoice population 23 compress 32 160 context.task context.seen context.left context.right).outcome = none ↔
      badTape population context (observedTape population compress context) = true := by
  rw [CollisionRetryDiamond.scoped_choice_failure_iff]
  simp only [badTape, Option.isNone_iff_eq_none, CollisionRetryProbability.tape_retry_failure_iff]
  constructor
  · intro failed attempt
    exact failed attempt.val attempt.isLt
  · intro failed attempt within
    exact failed ⟨attempt, within⟩

theorem local_tape_bound (population : Nat) (sourceSize : population = 65536) (context : Context (Fin population))
    (seenBound : context.seen.toFinset.card ≤ 511) :
    Fintype.card {tape : Fin 23 → CollisionRetryProbability.Sample population // badTape population context tape = true} * 2 ^ 138 ≤
      Fintype.card (Fin 23 → CollisionRetryProbability.Sample population) := by
  let equivalence : {tape : Fin 23 → CollisionRetryProbability.Sample population // badTape population context tape = true} ≃
      {tape : Fin 23 → CollisionRetryProbability.Sample population //
        (CollisionReliabilityController.retry (CollisionRetryProbability.tapeRun population context.seen.toFinset 23 tape) 23 0).outcome = none} :=
    Equiv.subtypeEquivRight (fun _ => Option.isNone_iff_eq_none)
  rw [Fintype.card_congr equivalence]
  exact CollisionRetryProbability.retry_23_local_bound population sourceSize context.seen.toFinset seenBound

theorem reached_witness {Universe Key : Type} [Fintype Universe] [DecidableEq Key]
    (context : Universe → Option Key) (value : Key) (member : value ∈ CollisionRequestProtocol.reachedContexts context) :
    ∃ sample, context sample = some value := by
  obtain ⟨sample, _, present⟩ := Finset.mem_biUnion.mp member
  cases found : context sample with
  | none => simp [found] at present
  | some actual =>
      have same : value = actual := by simpa [found] using present
      subst actual
      exact ⟨sample, found⟩

variable {Universe : Type} [Fintype Universe]

def requestEvent (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (depth : Nat) (leaves : List (Fin population)) (wanted : Nat) : Finset Universe :=
  CollisionRequestProtocol.requestEvent (fun sample => actualContext population (compress sample) depth leaves wanted)
    (fun _ => Fin 23 → CollisionRetryProbability.Sample population)
    (fun context sample => observedTape population (compress sample) context) (badTape population)

theorem request_event_iff (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (depth : Nat) (leaves : List (Fin population)) (wanted : Nat) (sample : Universe) :
    sample ∈ requestEvent population compress depth leaves wanted ↔
      ∃ context, actualContext population (compress sample) depth leaves wanted = some context ∧
        (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 32 160
          context.task context.seen context.left context.right).outcome = none := by
  constructor
  · intro member
    cases reached : actualContext population (compress sample) depth leaves wanted with
    | none => simp [requestEvent, CollisionRequestProtocol.requestEvent, reached] at member
    | some context =>
        have bad : badTape population context (observedTape population (compress sample) context) = true := by
          simpa [requestEvent, CollisionRequestProtocol.requestEvent, reached] using member
        exact ⟨context, rfl, (actual_choice_failure_iff population (compress sample) context).mpr bad⟩
  · rintro ⟨context, reached, empty⟩
    have bad := (actual_choice_failure_iff population (compress sample) context).mp empty
    simpa [requestEvent, CollisionRequestProtocol.requestEvent, reached] using bad

theorem source_request_bound (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (depth : Nat) (depthBound : depth ≤ 10)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth) (wanted : Nat)
    (Rest : Context (Fin population) → Type) [∀ context, Fintype (Rest context)]
    (law : ∀ context, {sample : Universe // actualContext population (compress sample) depth leaves wanted = some context} ≃
      ((Fin 23 → CollisionRetryProbability.Sample population) × Rest context))
    (coordinates : ∀ context sample, (law context sample).1 = observedTape population (compress sample.val) context) :
    (requestEvent population compress depth leaves wanted).card * 2 ^ 138 ≤ Fintype.card Universe := by
  apply CollisionRequestProtocol.request_event_bound
    (fun sample => actualContext population (compress sample) depth leaves wanted)
    (fun _ => Fin 23 → CollisionRetryProbability.Sample population) Rest
    (fun context sample => observedTape population (compress sample) context) (badTape population) law coordinates (2 ^ 138)
  intro context reached
  obtain ⟨sample, found⟩ := reached_witness _ context reached
  have bounds := actual_context_bounds population (compress sample) depth depthBound leaves size wanted context found
  exact local_tape_bound population sourceSize context bounds.2.2

def buildFailure (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (depth : Nat) (leaves : List (Fin population)) : Finset Universe :=
  Finset.univ.filter (fun sample => (CollisionRetryDiamond.build
    (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 32 160) depth leaves 0).outcome.isNone)

set_option maxRecDepth 4096 in
theorem build_failure_covered [DecidableEq Universe] (population : Nat)
    (compress : Universe → Fin population → Block → Fin population) (depth : Nat) (depthBound : depth ≤ 10)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth) :
    buildFailure population compress depth leaves ⊆ (Finset.univ : Finset (Fin 1023)).biUnion
      (fun wanted => requestEvent population compress depth leaves wanted.val) := by
  intro sample member
  have failed : (CollisionRetryDiamond.build
      (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 32 160) depth leaves 0).outcome = none := by
    simpa only [buildFailure, Finset.mem_filter, Finset.mem_univ, true_and, Option.isNone_iff_eq_none] using member
  obtain ⟨wanted, context, reached, empty⟩ := build_failure_context (compress sample)
    (CollisionRetryDiamond.scopedChoice population 23 (compress sample) 32 160)
    (CollisionRetryDiamond.scoped_choice_sound population 23 (compress sample) 32 160) depth depthBound leaves 0 size failed
  have bounds := actual_context_bounds population (compress sample) depth depthBound leaves size wanted context reached
  exact Finset.mem_biUnion.mpr ⟨⟨wanted, bounds.2.1⟩, Finset.mem_univ _,
    (request_event_iff population compress depth leaves wanted sample).mpr ⟨context, reached, empty⟩⟩

/-- Explicit random-compression model for the actual reached requests.
The fields give uniform fresh coordinates, never a requested error tail. -/
structure FreshModel (population : Nat) (compress : Universe → Fin population → Block → Fin population)
    (depth : Nat) (leaves : List (Fin population)) where
  Rest : Fin 1023 → Context (Fin population) → Type
  finite : ∀ wanted context, Fintype (Rest wanted context)
  split : ∀ wanted context,
    {sample : Universe // actualContext population (compress sample) depth leaves wanted.val = some context} ≃
      ((Fin 23 → CollisionRetryProbability.Sample population) × Rest wanted context)
  coordinates : ∀ wanted context sample, (split wanted context sample).1 = observedTape population (compress sample.val) context

theorem model_request_bound (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (depth : Nat) (depthBound : depth ≤ 10)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (model : FreshModel population compress depth leaves) (wanted : Fin 1023) :
    (requestEvent population compress depth leaves wanted.val).card * 2 ^ 138 ≤ Fintype.card Universe := by
  let : ∀ context, Fintype (model.Rest wanted context) := model.finite wanted
  exact source_request_bound population sourceSize compress depth depthBound leaves size wanted.val
    (model.Rest wanted) (model.split wanted) (model.coordinates wanted)

set_option maxRecDepth 4096 in
theorem build_failure_bound [DecidableEq Universe] (population : Nat) (sourceSize : population = 65536)
    (compress : Universe → Fin population → Block → Fin population) (depth : Nat) (depthBound : depth ≤ 10)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (model : FreshModel population compress depth leaves) :
    (buildFailure population compress depth leaves).card * 2 ^ 138 ≤ 1023 * Fintype.card Universe := by
  have covered := build_failure_covered population compress depth depthBound leaves size
  calc
    _ ≤ ((Finset.univ : Finset (Fin 1023)).biUnion
        (fun wanted => requestEvent population compress depth leaves wanted.val)).card * 2 ^ 138 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card covered)
    _ ≤ (∑ wanted : Fin 1023, (requestEvent population compress depth leaves wanted.val).card) * 2 ^ 138 :=
      Nat.mul_le_mul_right _ Finset.card_biUnion_le
    _ = ∑ wanted : Fin 1023, (requestEvent population compress depth leaves wanted.val).card * 2 ^ 138 := Finset.sum_mul _ _ _
    _ ≤ ∑ _wanted : Fin 1023, Fintype.card Universe := by
      apply Finset.sum_le_sum
      intro wanted _
      exact model_request_bound population sourceSize compress depth depthBound leaves size model wanted
    _ = _ := by simp

end Cryptopals.CollisionRequestDiamond
