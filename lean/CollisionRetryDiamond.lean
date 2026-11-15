import CollisionFiniteProcess
import CollisionDiamondPaths
import CollisionHerdingController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionRetryDiamond

open CollisionJouxController CollisionDiamondMerge CollisionDiamondController

variable {State : Type}

abbrev Choice (State : Type) := Nat → List State → State → State →
  CollisionReliabilityController.Report (Block × Block × State)

def ChoiceSound (compress : State → Block → State) (choose : Choice State) : Prop :=
  ∀ task seen left right triple, (choose task seen left right).outcome = some triple →
    compress left triple.1 = triple.2.2 ∧ compress right triple.2.1 = triple.2.2 ∧
      triple.1.length = 16 ∧ triple.2.1.length = 16 ∧ triple.2.2 ∉ seen

/-- A failed choice already includes all exhausted retries and rejected
parents. Every accepted choice is inserted once and gets a unique task ID. -/
def merge (choose : Choice State) : List State → List State → Nat → CollisionReliabilityController.Report (Level State)
  | [], _, _ => ⟨some ⟨[], []⟩, 0⟩
  | [_], _, _ => ⟨none, 0⟩
  | left :: right :: rest, seen, task =>
      let chosen := choose task seen left right
      match chosen.outcome with
      | none => ⟨none, chosen.calls⟩
      | some (leftBlock, rightBlock, parent) =>
          let following := merge choose rest (parent :: seen) (task + 1)
          ⟨following.outcome.map (fun output =>
            ⟨parent :: output.parents, (left, leftBlock, parent) :: (right, rightBlock, parent) :: output.edges⟩),
            chosen.calls + following.calls⟩

theorem merge_sound (compress : State → Block → State) (choose : Choice State) (sound : ChoiceSound compress choose)
    (current seen : List State) (task : Nat) (output : Level State)
    (returned : (merge choose current seen task).outcome = some output) :
    CollisionDiamondMerge.Invariant compress current seen output := by
  induction current using List.twoStepInduction generalizing seen task output with
  | nil =>
      simp only [merge, Option.some.injEq] at returned
      subst output
      simp [CollisionDiamondMerge.Invariant]
  | singleton state => simp [merge] at returned
  | cons_cons left right rest ih =>
      cases hit : (choose task seen left right).outcome with
      | none => simp [merge, hit] at returned
      | some triple =>
          rcases triple with ⟨leftBlock, rightBlock, parent⟩
          cases tail : (merge choose rest (parent :: seen) (task + 1)).outcome with
          | none => simp [merge, hit, tail] at returned
          | some following =>
              simp only [merge, hit, tail, Option.map_some, Option.some.injEq] at returned
              subst output
              obtain ⟨unique, fresh, keys, count, valid⟩ := ih (parent :: seen) (task + 1) following tail
              obtain ⟨leftOutput, rightOutput, leftWidth, rightWidth, absent⟩ := sound task seen left right _ hit
              refine ⟨List.nodup_cons.mpr ⟨?_, unique⟩, ?_, ?_, ?_, ?_⟩
              · exact fun member => fresh parent member (by simp)
              · intro value member
                rcases List.mem_cons.mp member with rfl | later
                · exact absent
                · exact fun old => fresh value later (List.mem_cons_of_mem _ old)
              · simp only [List.map_cons, keys]
              · simp only [List.length_cons]; omega
              · intro edge member
                rcases List.mem_cons.mp member with rfl | later
                · exact ⟨leftOutput, leftWidth, by simp⟩
                · rcases List.mem_cons.mp later with rfl | last
                  · exact ⟨rightOutput, rightWidth, by simp⟩
                  · obtain ⟨correct, width, member⟩ := valid edge last
                    exact ⟨correct, width, List.mem_cons_of_mem _ member⟩

theorem merge_work (choose : Choice State) (cap : Nat)
    (bounded : ∀ task seen left right, (choose task seen left right).calls ≤ cap)
    (current seen : List State) (task : Nat) :
    (merge choose current seen task).calls ≤ current.length / 2 * cap := by
  induction current using List.twoStepInduction generalizing seen task with
  | nil => simp [merge]
  | singleton state => simp [merge]
  | cons_cons left right rest ih =>
      have head := bounded task seen left right
      have count : (left :: right :: rest).length / 2 = rest.length / 2 + 1 := by simp; omega
      rw [count, Nat.add_mul, Nat.one_mul]
      cases hit : (choose task seen left right).outcome with
      | none => simp only [merge, hit]; omega
      | some triple =>
          have following := ih (triple.2.2 :: seen) (task + 1)
          simp only [merge, hit]
          simpa only [Nat.add_comm] using Nat.add_le_add head following

theorem merge_failure_origin (choose : Choice State) (current seen : List State) (task : Nat)
    (even : current.length % 2 = 0) (failed : (merge choose current seen task).outcome = none) :
    ∃ offset < current.length / 2, ∃ previous left right,
      previous.length = seen.length + offset ∧ (choose (task + offset) previous left right).outcome = none := by
  induction current using List.twoStepInduction generalizing seen task with
  | nil => simp [merge] at failed
  | singleton state => simp at even
  | cons_cons left right rest ih =>
      have count : (left :: right :: rest).length / 2 = rest.length / 2 + 1 := by simp; omega
      cases hit : (choose task seen left right).outcome with
      | none => exact ⟨0, by omega, seen, left, right, by simp, by simpa using hit⟩
      | some triple =>
          have later : (merge choose rest (triple.2.2 :: seen) (task + 1)).outcome = none := by
            simpa [merge, hit] using failed
          obtain ⟨offset, within, previous, failedLeft, failedRight, length, empty⟩ :=
            ih (triple.2.2 :: seen) (task + 1) (by simp only [List.length_cons] at even; omega) later
          refine ⟨offset + 1, by omega, previous, failedLeft, failedRight, ?_, ?_⟩
          · simp only [List.length_cons] at length
            omega
          · simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using empty

def build (choose : Choice State) : Nat → List State → Nat → CollisionReliabilityController.Report (Diamond State)
  | 0, [root], _ => ⟨some ⟨root, []⟩, 0⟩
  | 0, _, _ => ⟨none, 0⟩
  | depth + 1, current, task =>
      let merged := merge choose current [] task
      match merged.outcome with
      | none => ⟨none, merged.calls⟩
      | some next =>
          let following := build choose depth next.parents (task + current.length / 2)
          ⟨following.outcome.map (fun diamond => ⟨diamond.root, next :: diamond.levels⟩), merged.calls + following.calls⟩

theorem build_certified (compress : State → Block → State) (choose : Choice State) (sound : ChoiceSound compress choose)
    (depth : Nat) (current : List State) (task : Nat) (diamond : Diamond State)
    (returned : (build choose depth current task).outcome = some diamond) :
    diamond.levels.length = depth ∧ Certified compress current diamond.levels diamond.root := by
  induction depth generalizing current task diamond with
  | zero =>
      cases current with
      | nil => simp [build] at returned
      | cons root rest =>
          cases rest with
          | nil =>
              simp only [build, Option.some.injEq] at returned
              subst diamond
              exact ⟨rfl, rfl⟩
          | cons state tail => simp [build] at returned
  | succ depth ih =>
      cases merged : (merge choose current [] task).outcome with
      | none => simp [build, merged] at returned
      | some next =>
          cases built : (build choose depth next.parents (task + current.length / 2)).outcome with
          | none => simp [build, merged, built] at returned
          | some following =>
              simp only [build, merged, built, Option.map_some, Option.some.injEq] at returned
              subst diamond
              obtain ⟨count, valid⟩ := ih next.parents (task + current.length / 2) following built
              exact ⟨by simp [count], merge_sound compress choose sound current [] task next merged, valid⟩

theorem build_work (compress : State → Block → State) (choose : Choice State) (sound : ChoiceSound compress choose)
    (cap : Nat) (bounded : ∀ task seen left right, (choose task seen left right).calls ≤ cap)
    (depth : Nat) (current : List State) (task : Nat) (size : current.length = 2 ^ depth) :
    (build choose depth current task).calls ≤ CollisionConstructionCosts.diamondMerges depth * cap := by
  induction depth generalizing current task with
  | zero =>
      cases current with
      | nil => simp at size
      | cons root rest =>
          have empty : rest = [] := by simpa using size
          subst rest
          simp [build]
  | succ depth ih =>
      have first := merge_work choose cap bounded current [] task
      have half : current.length / 2 = 2 ^ depth := by rw [size, Nat.pow_succ]; omega
      rw [half] at first
      rw [CollisionDiamondController.merges_succ, Nat.add_mul]
      cases merged : (merge choose current [] task).outcome with
      | none => simp only [build, merged]; omega
      | some next =>
          have valid := merge_sound compress choose sound current [] task next merged
          have nextSize : next.parents.length = 2 ^ depth := by
            have count := valid.2.2.2.1
            rw [size, Nat.pow_succ] at count
            omega
          have later := ih next.parents (task + current.length / 2) nextSize
          simp only [build, merged]
          omega

/-- Every failed admitted diamond exposes one exhausted local choice.
Its task and forbidden-parent count satisfy the source probability domain. -/
theorem build_failure_origin (compress : State → Block → State) (choose : Choice State) (sound : ChoiceSound compress choose)
    (depth : Nat) (depthBound : depth ≤ 10) (current : List State) (task : Nat)
    (size : current.length = 2 ^ depth) (failed : (build choose depth current task).outcome = none) :
    ∃ failedTask previous left right, task ≤ failedTask ∧
      failedTask < task + CollisionConstructionCosts.diamondMerges depth ∧ previous.length ≤ 511 ∧
      (choose failedTask previous left right).outcome = none := by
  induction depth generalizing current task with
  | zero =>
      cases current with
      | nil => simp at size
      | cons root rest =>
          have empty : rest = [] := by simpa using size
          subst rest
          simp [build] at failed
  | succ depth ih =>
      have half : current.length / 2 = 2 ^ depth := by rw [size, Nat.pow_succ]; omega
      have pairCount := CollisionDiamondController.merges_succ depth
      cases merged : (merge choose current [] task).outcome with
      | none =>
          have even : current.length % 2 = 0 := by rw [size, Nat.pow_succ]; omega
          obtain ⟨offset, within, previous, left, right, seenLength, empty⟩ :=
            merge_failure_origin choose current [] task even merged
          have small : 2 ^ depth ≤ 512 := by
            exact (Nat.pow_le_pow_right (by decide) (show depth ≤ 9 by omega))
          refine ⟨task + offset, previous, left, right, by omega, ?_, ?_, empty⟩
          · rw [half] at within
            omega
          · simp only [List.length_nil, Nat.zero_add] at seenLength
            rw [half] at within
            omega
      | some next =>
          have valid := merge_sound compress choose sound current [] task next merged
          have nextSize : next.parents.length = 2 ^ depth := by
            have count := valid.2.2.2.1
            rw [size, Nat.pow_succ] at count
            omega
          have later : (build choose depth next.parents (task + current.length / 2)).outcome = none := by
            simpa [build, merged] using failed
          obtain ⟨failedTask, previous, left, right, lower, upper, seenBound, empty⟩ :=
            ih (by omega) next.parents (task + current.length / 2) nextSize later
          exact ⟨failedTask, previous, left, right, by omega, by omega, seenBound, empty⟩

theorem built_path [DecidableEq State] (compress : State → Block → State) (choose : Choice State)
    (sound : ChoiceSound compress choose) (encode : State → Nat) (injective : Function.Injective encode)
    (depth : Nat) (current : List State) (task : Nat) (diamond : Diamond State)
    (returned : (build choose depth current task).outcome = some diamond) (leaf : State) (member : leaf ∈ current) :
    ∃ path, CollisionDiamondPaths.read encode diamond.levels leaf = some (path, diamond.root) ∧
      path.length = depth ∧ CollisionByteMessages.UniformWidth 16 path ∧ Joux.iterate compress leaf path = diamond.root := by
  obtain ⟨count, certified⟩ := build_certified compress choose sound depth current task diamond returned
  obtain ⟨path, found, length, width, reaches⟩ := CollisionDiamondPaths.certified_path
    compress encode injective current diamond.levels diamond.root certified leaf member
  exact ⟨path, found, length.trans count, width, reaches⟩

def scopedChoice (population retries : Nat)
    (compress : Fin population → Block → Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte) :
    Choice (Fin population) := fun task seen left right =>
  let result := CollisionReliabilityController.retry
    (CollisionReliabilityController.scopedRun population retries task compress left right leftDomain rightDomain seen.toFinset) retries 0
  ⟨result.outcome.map (fun saved =>
      (CollisionCounterEncoding.block leftDomain
        (CollisionReliabilityController.freshCounter population retries task saved.1 saved.2.1.val),
       CollisionCounterEncoding.block rightDomain
        (CollisionReliabilityController.freshCounter population retries task saved.1 saved.2.2.1.val), saved.2.2.2)),
    result.calls⟩

theorem scoped_choice_sound (population retries : Nat) (compress : Fin population → Block → Fin population)
    (leftDomain rightDomain : CollisionCounterEncoding.Byte) :
    ChoiceSound compress (scopedChoice population retries compress leftDomain rightDomain) := by
  intro task seen left right triple found
  cases produced : (CollisionReliabilityController.retry
      (CollisionReliabilityController.scopedRun population retries task compress left right leftDomain rightDomain seen.toFinset)
      retries 0).outcome with
  | none => simp [scopedChoice, produced] at found
  | some saved =>
      have same : (CollisionCounterEncoding.block leftDomain
          (CollisionReliabilityController.freshCounter population retries task saved.1 saved.2.1.val),
          CollisionCounterEncoding.block rightDomain
          (CollisionReliabilityController.freshCounter population retries task saved.1 saved.2.2.1.val), saved.2.2.2) = triple := by
        simpa [scopedChoice, produced] using found
      subst triple
      have valid := CollisionReliabilityController.scoped_retry_sound population retries task compress left right leftDomain rightDomain
        seen.toFinset saved produced
      exact ⟨valid.2.1, valid.2.2.1, CollisionCounterEncoding.block_width _ _,
        CollisionCounterEncoding.block_width _ _, by simpa using valid.2.2.2⟩

theorem scoped_choice_work (population : Nat) (sourceSize : population = 65536) (retries : Nat)
    (compress : Fin population → Block → Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (task : Nat) (seen : List (Fin population)) (left right : Fin population) :
    (scopedChoice population retries compress leftDomain rightDomain task seen left right).calls ≤ retries * (4 * population) :=
  CollisionReliabilityController.scoped_retry_work population sourceSize retries task compress left right leftDomain rightDomain seen.toFinset

theorem scoped_choice_failure_iff (population retries : Nat) (compress : Fin population → Block → Fin population)
    (leftDomain rightDomain : CollisionCounterEncoding.Byte) (task : Nat) (seen : List (Fin population))
    (left right : Fin population) :
    (scopedChoice population retries compress leftDomain rightDomain task seen left right).outcome = none ↔
      ∀ attempt < retries, (CollisionReliabilityController.sourceAttempt population seen.toFinset
        (CollisionReliabilityController.counterDraw population retries task attempt compress left right leftDomain rightDomain)).outcome = none := by
  simp only [scopedChoice, Option.map_eq_none_iff, CollisionReliabilityController.retry_failure_iff,
    CollisionReliabilityController.scopedRun, Nat.zero_add]

theorem source_build_certified (population retries : Nat) (compress : Fin population → Block → Fin population)
    (leftDomain rightDomain : CollisionCounterEncoding.Byte) (depth : Nat) (leaves : List (Fin population))
    (diamond : Diamond (Fin population))
    (returned : (build (scopedChoice population retries compress leftDomain rightDomain) depth leaves 0).outcome = some diamond) :
    diamond.levels.length = depth ∧ Certified compress leaves diamond.levels diamond.root :=
  build_certified compress _ (scoped_choice_sound population retries compress leftDomain rightDomain) depth leaves 0 diamond returned

theorem source_build_work (population : Nat) (sourceSize : population = 65536) (retries : Nat)
    (compress : Fin population → Block → Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (depth : Nat) (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth) :
    (build (scopedChoice population retries compress leftDomain rightDomain) depth leaves 0).calls ≤
      CollisionConstructionCosts.diamondMerges depth * (retries * (4 * population)) :=
  build_work compress _ (scoped_choice_sound population retries compress leftDomain rightDomain) _
    (scoped_choice_work population sourceSize retries compress leftDomain rightDomain) depth leaves 0 size

theorem source_build_failure_origin (population retries : Nat) (compress : Fin population → Block → Fin population)
    (leftDomain rightDomain : CollisionCounterEncoding.Byte) (depth : Nat) (depthBound : depth ≤ 10)
    (leaves : List (Fin population)) (size : leaves.length = 2 ^ depth)
    (failed : (build (scopedChoice population retries compress leftDomain rightDomain) depth leaves 0).outcome = none) :
    ∃ task : Nat, ∃ previous : List (Fin population), ∃ left right : Fin population,
      task < 1024 ∧ previous.toFinset.card ≤ 511 ∧
      ∀ attempt < retries, (CollisionReliabilityController.sourceAttempt population previous.toFinset
        (CollisionReliabilityController.counterDraw population retries task attempt compress left right leftDomain rightDomain)).outcome = none := by
  obtain ⟨task, previous, left, right, _, upper, seenBound, empty⟩ :=
    build_failure_origin compress _ (scoped_choice_sound population retries compress leftDomain rightDomain)
      depth depthBound leaves 0 size failed
  have powers : 2 ^ depth ≤ 1024 := Nat.pow_le_pow_right (by decide) depthBound
  have pairs := CollisionConstructionCosts.exact_diamond_pair_count depth
  exact ⟨task, previous, left, right, by omega, previous.toFinset_card_le.trans seenBound,
    (scoped_choice_failure_iff population retries compress leftDomain rightDomain task previous left right).mp empty⟩

open CollisionHerdingController in
theorem reveal_on_retry_hit [DecidableEq State] (compress : State → Block → State) (choose : Choice State)
    (sound : ChoiceSound compress choose) (encode : State → Nat) (injective : Function.Injective encode)
    (depth : Nat) (initial : State) (leaves : List State) (diamond : Diamond State)
    (built : (build choose depth leaves 0).outcome = some diamond)
    (prefixBlocks candidates : List Block) (leaf : State) (block : Block)
    (found : (bridge compress encode initial prefixBlocks leaves candidates).hit = some (leaf, block)) :
    ∃ prediction, (reveal compress encode initial leaves diamond prefixBlocks candidates).outcome = .ok prediction ∧
      prediction.revealed.length = prefixBlocks.length + 1 + depth ∧
      prediction.commitment = commitment compress diamond prefixBlocks.length ∧
      Joux.iterate compress initial (prediction.revealed ++ padding prediction.revealed.length) = prediction.commitment := by
  obtain ⟨member, _, bridgeHit⟩ := bridge_sound compress encode injective initial prefixBlocks leaves candidates leaf block found
  obtain ⟨path, saved, length, _, reaches⟩ := built_path compress choose sound encode injective depth leaves 0 diamond built leaf member
  have levelCount := (build_certified compress choose sound depth leaves 0 diamond built).1
  have messageLength : (prefixBlocks ++ [block] ++ path).length = prefixBlocks.length + 1 + diamond.levels.length := by
    simp only [List.length_append, List.length_cons, List.length_nil, length, levelCount]
  have messageState : Joux.iterate compress initial (prefixBlocks ++ [block] ++ path) = diamond.root := by
    simpa only [List.append_assoc, List.cons_append, List.nil_append] using
      Herding.bridge_and_path_reach_commitment compress initial leaf diamond.root prefixBlocks path block bridgeHit reaches
  have digestEqual : Joux.iterate compress initial
      ((prefixBlocks ++ [block] ++ path) ++ padding (prefixBlocks ++ [block] ++ path).length) =
      commitment compress diamond prefixBlocks.length := by
    rw [Joux.iterate_append, messageState, messageLength]
    rfl
  have checkedEqual : Joux.iterate compress initial
      ((prefixBlocks ++ [block] ++ path) ++ padding (prefixBlocks.length + 1 + diamond.levels.length)) =
      commitment compress diamond prefixBlocks.length := by simpa only [messageLength] using digestEqual
  refine ⟨⟨prefixBlocks ++ [block] ++ path, commitment compress diamond prefixBlocks.length, leaf, block,
      prefixBlocks.length + 1 + diamond.levels.length⟩, ?_, ?_, rfl, digestEqual⟩
  · simp only [reveal, found, saved, ne_eq, not_true_eq_false, messageLength, checkedEqual, ↓reduceIte]
  · simpa only [levelCount] using messageLength

open CollisionHerdingController in
theorem whole_no_prediction_iff [DecidableEq State] (compress : State → Block → State) (choose : Choice State)
    (sound : ChoiceSound compress choose) (encode : State → Nat) (injective : Function.Injective encode)
    (depth : Nat) (initial : State) (leaves : List State) (prefixBlocks candidates : List Block) :
    (¬ ∃ diamond prediction, (build choose depth leaves 0).outcome = some diamond ∧
      (reveal compress encode initial leaves diamond prefixBlocks candidates).outcome = .ok prediction) ↔
    (build choose depth leaves 0).outcome = none ∨
      (bridge compress encode initial prefixBlocks leaves candidates).hit = none := by
  cases built : (build choose depth leaves 0).outcome with
  | none => simp
  | some diamond =>
      constructor
      · intro absent
        cases found : (bridge compress encode initial prefixBlocks leaves candidates).hit with
        | none => exact Or.inr rfl
        | some pair =>
            obtain ⟨prediction, returned, _⟩ := reveal_on_retry_hit compress choose sound encode injective depth initial leaves diamond
              built prefixBlocks candidates pair.1 pair.2 found
            exact False.elim (absent ⟨diamond, prediction, rfl, returned⟩)
      · intro failed ⟨other, prediction, same, returned⟩
        have empty : (bridge compress encode initial prefixBlocks leaves candidates).hit = none := by simpa only [built, Option.some_ne_none, false_or] using failed
        simp [reveal, empty] at returned

end Cryptopals.CollisionRetryDiamond
