import CollisionRetryDiamond
import CollisionExpandableSelection
import CollisionExpandablePublic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionRetryExpandable

open CollisionJouxController

variable {State : Type}

structure Expansion (State : Type) where
  stages : List (List Block × List Block)
  state : State

def build (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State) :
    Nat → Nat → Nat → State → CollisionReliabilityController.Report (Expansion State)
  | 0, _, _, state => ⟨some ⟨[], state⟩, 0⟩
  | remaining + 1, level, task, state =>
      let dummy := CollisionExpandableController.dummy remaining level
      let collision := choose task [] state (Joux.iterate compress state dummy)
      match collision.outcome with
      | none => ⟨none, dummy.length + collision.calls⟩
      | some (short, tail, output) =>
          let following := build compress choose remaining (level + 1) (task + 1) output
          ⟨following.outcome.map (fun rest => ⟨([short], dummy ++ [tail]) :: rest.stages, rest.state⟩),
            dummy.length + collision.calls + following.calls⟩

def Certified (compress : State → Block → State) (initial : State) (levels : Nat) (report : Expansion State) : Prop :=
  report.stages.length = levels ∧ ExpandableFull.validStages compress initial report.stages ∧
    ExpandableFull.wellSized report.stages ∧ ExpandableFull.finalState compress initial report.stages = report.state ∧
    ∀ stage ∈ report.stages, CollisionByteMessages.UniformWidth 16 stage.1 ∧ CollisionByteMessages.UniformWidth 16 stage.2

theorem build_certified (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (levels level task : Nat) (initial : State)
    (report : Expansion State) (returned : (build compress choose levels level task initial).outcome = some report) :
    Certified compress initial levels report := by
  induction levels generalizing level task initial report with
  | zero =>
      simp only [build, Option.some.injEq] at returned
      subst report
      simp [Certified, ExpandableFull.validStages, ExpandableFull.wellSized, ExpandableFull.finalState]
  | succ levels ih =>
      cases hit : (choose task [] initial (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))).outcome with
      | none => simp [build, hit] at returned
      | some triple =>
          rcases triple with ⟨short, tail, output⟩
          cases built : (build compress choose levels (level + 1) (task + 1) output).outcome with
          | none => simp [build, hit, built] at returned
          | some rest =>
              simp only [build, hit, built, Option.map_some, Option.some.injEq] at returned
              subst report
              obtain ⟨shortOutput, longOutput, shortWidth, tailWidth, _⟩ := sound task [] initial _ _ hit
              obtain ⟨count, valid, sized, final, widths⟩ := ih (level + 1) (task + 1) output rest built
              have longState : Joux.iterate compress initial (CollisionExpandableController.dummy levels level ++ [tail]) = output := by
                rw [Joux.iterate_append]
                exact longOutput
              have shortState : Joux.iterate compress initial [short] = output := shortOutput
              refine ⟨by simp [count], ?_, ?_, ?_, ?_⟩
              · change Joux.iterate compress initial [short] = Joux.iterate compress initial
                  (CollisionExpandableController.dummy levels level ++ [tail]) ∧ _
                rw [shortState, longState]
                exact ⟨rfl, valid⟩
              · change ([short] : List Block).length = 1 ∧
                  (CollisionExpandableController.dummy levels level ++ [tail]).length = 1 + 2 ^ rest.stages.length ∧ _
                exact ⟨rfl, by simp [CollisionExpandableController.dummy, CollisionExpandableController.counters_length, count, Nat.add_comm], sized⟩
              · change ExpandableFull.finalState compress (Joux.iterate compress initial [short]) rest.stages = rest.state
                rw [shortState]
                exact final
              · intro stage member
                rcases List.mem_cons.mp member with rfl | later
                · constructor
                  · intro block member
                    simpa using (List.mem_singleton.mp member ▸ shortWidth)
                  · intro block member
                    rcases List.mem_append.mp member with inDummy | inTail
                    · exact CollisionExpandableController.counters_width _ _ block inDummy
                    · simpa using (List.mem_singleton.mp inTail ▸ tailWidth)
                · exact widths stage later

theorem build_work (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (cap : Nat) (bounded : ∀ task seen left right, (choose task seen left right).calls ≤ cap)
    (levels level task : Nat) (initial : State) :
    (build compress choose levels level task initial).calls ≤ levels * cap + CollisionConstructionCosts.dummyBlocks levels := by
  induction levels generalizing level task initial with
  | zero => simp [build, CollisionConstructionCosts.dummyBlocks, CollisionSearchSchedule.budgets]
  | succ levels ih =>
      have first := bounded task [] initial (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))
      have dummyLength : (CollisionExpandableController.dummy levels level).length = 2 ^ levels :=
        CollisionExpandableController.counters_length _ _
      rw [CollisionExpandableController.dummy_work_succ, Nat.succ_mul]
      cases hit : (choose task [] initial (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))).outcome with
      | none => simp only [build, hit]; rw [dummyLength]; omega
      | some triple =>
          rcases triple with ⟨short, tail, output⟩
          have later := ih (level + 1) (task + 1) output
          simp only [build, hit]
          rw [dummyLength]
          omega

theorem build_failure_origin (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (levels level task : Nat) (initial : State) (failed : (build compress choose levels level task initial).outcome = none) :
    ∃ offset < levels, ∃ remaining failedLevel state,
      (choose (task + offset) [] state (Joux.iterate compress state (CollisionExpandableController.dummy remaining failedLevel))).outcome = none := by
  induction levels generalizing level task initial with
  | zero => simp [build] at failed
  | succ levels ih =>
      cases hit : (choose task [] initial (Joux.iterate compress initial (CollisionExpandableController.dummy levels level))).outcome with
      | none => exact ⟨0, by omega, levels, level, initial, by simpa using hit⟩
      | some triple =>
          have later : (build compress choose levels (level + 1) (task + 1) triple.2.2).outcome = none := by
            simpa [build, hit] using failed
          obtain ⟨offset, within, remaining, failedLevel, state, empty⟩ := ih (level + 1) (task + 1) triple.2.2 later
          exact ⟨offset + 1, by omega, remaining, failedLevel, state,
            by simpa [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm] using empty⟩

theorem expand_to (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (levels level task wanted : Nat) (initial : State)
    (report : Expansion State) (returned : (build compress choose levels level task initial).outcome = some report)
    (inside : levels ≤ wanted ∧ wanted < levels + 2 ^ levels) :
    (CollisionExpandableSelection.expandTo report.stages wanted).length = wanted ∧
      Joux.iterate compress initial (CollisionExpandableSelection.expandTo report.stages wanted) = report.state := by
  obtain ⟨count, valid, sized, final, _⟩ := build_certified compress choose sound levels level task initial report returned
  have bounded : wanted - report.stages.length < 2 ^ report.stages.length := by rw [count]; omega
  constructor
  · have length := CollisionExpandableSelection.selected_length report.stages sized (wanted - report.stages.length) bounded
    change (ExpandableFull.selected _ _).length = _
    rw [length, count]
    omega
  · exact (ExpandableFull.selected_reaches compress initial report.stages _ valid
      (CollisionExpandableSelection.choices_count _ _)).trans final

theorem source_build_certified (population retries : Nat) (compress : Fin population → Block → Fin population)
    (leftDomain rightDomain : CollisionCounterEncoding.Byte) (levels level task : Nat) (initial : Fin population)
    (report : Expansion (Fin population))
    (returned : (build compress (CollisionRetryDiamond.scopedChoice population retries compress leftDomain rightDomain)
      levels level task initial).outcome = some report) : Certified compress initial levels report :=
  build_certified compress _ (CollisionRetryDiamond.scoped_choice_sound population retries compress leftDomain rightDomain)
    levels level task initial report returned

theorem source_build_work (population : Nat) (sourceSize : population = 65536) (retries : Nat)
    (compress : Fin population → Block → Fin population) (leftDomain rightDomain : CollisionCounterEncoding.Byte)
    (levels level task : Nat) (initial : Fin population) :
    (build compress (CollisionRetryDiamond.scopedChoice population retries compress leftDomain rightDomain)
      levels level task initial).calls ≤ levels * (retries * (4 * population)) + CollisionConstructionCosts.dummyBlocks levels :=
  build_work compress _ _ (CollisionRetryDiamond.scoped_choice_work population sourceSize retries compress leftDomain rightDomain)
    levels level task initial

theorem assembly_correct [DecidableEq State] (compress : State → Block → State)
    (choose : CollisionRetryDiamond.Choice State) (sound : CollisionRetryDiamond.ChoiceSound compress choose)
    (encode : State → Nat) (injective : Function.Injective encode) (levels level task : Nat) (initial : State)
    (report : Expansion State) (built : (build compress choose levels level task initial).outcome = some report)
    (target candidates : List Block) (index : Nat) (bridge : Block)
    (found : (CollisionExpandableBridge.search compress encode levels initial report.state target candidates).hit = some (index, bridge))
    (envelope : target.length ≤ levels + 2 ^ levels + 1) (pad : Nat → List Block) :
    (CollisionExpandableBridge.assemble report.stages index bridge target).length = target.length ∧
    Joux.iterate compress initial
      (CollisionExpandableBridge.assemble report.stages index bridge target ++
        pad (CollisionExpandableBridge.assemble report.stages index bridge target).length) =
      Joux.iterate compress initial (target ++ pad target.length) := by
  obtain ⟨lower, upper, _, bridgeHit⟩ := CollisionExpandableBridge.search_sound compress encode injective levels initial report.state
    target candidates index bridge found
  have inside : levels ≤ index - 1 ∧ index - 1 < levels + 2 ^ levels := by omega
  obtain ⟨prefixLength, prefixState⟩ := expand_to compress choose sound levels level task (index - 1) initial report built inside
  have totalLength : (CollisionExpandableBridge.assemble report.stages index bridge target).length = target.length := by
    simp only [CollisionExpandableBridge.assemble, List.length_append, List.length_cons, List.length_nil, List.length_drop, prefixLength]
    omega
  refine ⟨totalLength, ?_⟩
  have equal := ExpandableFull.equal_length_second_preimage compress pad initial report.state
    (CollisionExpandableSelection.expandTo report.stages (index - 1)) (target.take index) (target.drop index)
    bridge prefixState bridgeHit (by simpa only [CollisionExpandableBridge.assemble, List.take_append_drop] using totalLength)
  simpa only [List.take_append_drop, CollisionExpandableBridge.assemble] using equal

theorem assembly_width (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (levels level task : Nat) (initial : State)
    (report : Expansion State) (built : (build compress choose levels level task initial).outcome = some report)
    (target : List Block) (index : Nat) (bridge : Block)
    (targetWidth : CollisionByteMessages.UniformWidth 16 target) (bridgeWidth : bridge.length = 16) :
    CollisionByteMessages.UniformWidth 16 (CollisionExpandableBridge.assemble report.stages index bridge target) := by
  have widths := (build_certified compress choose sound levels level task initial report built).2.2.2.2
  have prefixWidth := CollisionExpandableBridge.selected_width report.stages
    (CollisionExpandableSelection.choices report.stages.length (index - 1 - report.stages.length)) widths
  intro block member
  simp only [CollisionExpandableBridge.assemble, List.mem_append, List.mem_singleton] at member
  rcases member with (inPrefix | rfl) | inSuffix
  · exact prefixWidth block inPrefix
  · exact bridgeWidth
  · exact targetWidth block (List.mem_of_mem_drop inSuffix)

def stageReport (report : Expansion State) (calls : Nat) : CollisionExpandableController.Report State :=
  ⟨report.stages, report.state, calls⟩

def run [DecidableEq State] (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (encode : State → Nat) (levels : Nat) (initial : State) (candidates : List Block) :
    Except CollisionExpandablePublic.Failure (CollisionExpandablePublic.Result State) :=
  let built := build compress choose levels 0 0 initial
  match built.outcome with
  | none => .error .stages
  | some report =>
      let bridge := CollisionExpandableBridge.search compress encode levels initial report.state
        (CollisionExpandablePublic.target levels) candidates
      match bridge.hit with
      | none => .error .bridge
      | some (index, block) => CollisionExpandablePublic.finish compress initial (CollisionExpandablePublic.target levels)
          (stageReport report built.calls) index block bridge.calls

theorem run_sound [DecidableEq State] (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (encode : State → Nat) (levels : Nat) (initial : State) (candidates : List Block)
    (result : CollisionExpandablePublic.Result State) (returned : run compress choose encode levels initial candidates = .ok result) :
    CollisionExpandablePublic.Correct compress initial result := by
  cases built : (build compress choose levels 0 0 initial).outcome with
  | none => simp [run, built] at returned
  | some report =>
      cases found : (CollisionExpandableBridge.search compress encode levels initial report.state
          (CollisionExpandablePublic.target levels) candidates).hit with
      | none => simp [run, built, found] at returned
      | some pair =>
          exact (CollisionExpandablePublic.finish_facts compress initial (CollisionExpandablePublic.target levels)
            (stageReport report (build compress choose levels 0 0 initial).calls) pair.1 pair.2 _ result
            (by simpa only [run, built, found] using returned)).2

theorem run_returns_on_hit [DecidableEq State] (compress : State → Block → State) (choose : CollisionRetryDiamond.Choice State)
    (sound : CollisionRetryDiamond.ChoiceSound compress choose) (encode : State → Nat) (injective : Function.Injective encode)
    (levels : Nat) (initial : State) (candidates : List Block)
    (candidateWidth : CollisionByteMessages.UniformWidth 16 candidates)
    (candidateDomain : ∀ block ∈ candidates, block.head? = some (112 : Byte))
    (report : Expansion State) (built : (build compress choose levels 0 0 initial).outcome = some report)
    (index : Nat) (bridge : Block)
    (found : (CollisionExpandableBridge.search compress encode levels initial report.state
      (CollisionExpandablePublic.target levels) candidates).hit = some (index, bridge)) :
    ∃ result, run compress choose encode levels initial candidates = .ok result ∧
      CollisionExpandablePublic.Correct compress initial result := by
  obtain ⟨_, _, member, _⟩ := CollisionExpandableBridge.search_sound compress encode injective levels initial report.state
    (CollisionExpandablePublic.target levels) candidates index bridge found
  have targetWidth : CollisionByteMessages.UniformWidth 16 (CollisionExpandablePublic.target levels) :=
    CollisionExpandableController.counters_width 96 (2 ^ levels)
  have forgedWidth := assembly_width compress choose sound levels 0 0 initial report built
    (CollisionExpandablePublic.target levels) index bridge targetWidth (candidateWidth bridge member)
  have distinct : (CollisionExpandableBridge.assemble report.stages index bridge (CollisionExpandablePublic.target levels)).flatten ≠
      (CollisionExpandablePublic.target levels).flatten := by
    intro equal
    have sameBlocks := CollisionByteMessages.flatten_injective 16 (by decide) _ _ forgedWidth targetWidth equal
    have bridgeIn : bridge ∈ CollisionExpandableBridge.assemble report.stages index bridge (CollisionExpandablePublic.target levels) := by
      simp [CollisionExpandableBridge.assemble]
    have originalDomain := CollisionExpandablePublic.target_domain levels bridge (sameBlocks ▸ bridgeIn)
    have newDomain := candidateDomain bridge member
    exact (by decide : (96 : Byte) ≠ 112) (Option.some.inj (originalDomain.symm.trans newDomain))
  obtain ⟨sameLength, sameDigest⟩ := assembly_correct compress choose sound encode injective levels 0 0 initial report built
    (CollisionExpandablePublic.target levels) candidates index bridge found (by rw [CollisionExpandablePublic.target_count]; omega)
    CollisionExpandablePublic.padding
  have byteLength : (CollisionExpandableBridge.assemble report.stages index bridge (CollisionExpandablePublic.target levels)).flatten.length =
      (CollisionExpandablePublic.target levels).flatten.length := by
    rw [CollisionByteMessages.flatten_length 16 _ forgedWidth, CollisionByteMessages.flatten_length 16 _ targetWidth, sameLength]
  have finish : ∃ result, CollisionExpandablePublic.finish compress initial (CollisionExpandablePublic.target levels)
      (stageReport report (build compress choose levels 0 0 initial).calls) index bridge
      (CollisionExpandableBridge.search compress encode levels initial report.state
        (CollisionExpandablePublic.target levels) candidates).calls = .ok result := by
    simp [CollisionExpandablePublic.finish, stageReport, distinct, byteLength, CollisionExpandablePublic.digest, sameDigest]
  obtain ⟨result, returned⟩ := finish
  have returnedRun : run compress choose encode levels initial candidates = .ok result := by
    simpa only [run, built, found] using returned
  exact ⟨result, returnedRun, run_sound compress choose encode levels initial candidates result returnedRun⟩

theorem whole_no_result_iff [DecidableEq State] (compress : State → Block → State)
    (choose : CollisionRetryDiamond.Choice State) (sound : CollisionRetryDiamond.ChoiceSound compress choose)
    (encode : State → Nat) (injective : Function.Injective encode) (levels : Nat) (initial : State) (candidates : List Block)
    (candidateWidth : CollisionByteMessages.UniformWidth 16 candidates)
    (candidateDomain : ∀ block ∈ candidates, block.head? = some (112 : Byte)) :
    (¬ ∃ result, run compress choose encode levels initial candidates = .ok result) ↔
      (build compress choose levels 0 0 initial).outcome = none ∨
      ∃ report, (build compress choose levels 0 0 initial).outcome = some report ∧
        (CollisionExpandableBridge.search compress encode levels initial report.state
          (CollisionExpandablePublic.target levels) candidates).hit = none := by
  cases built : (build compress choose levels 0 0 initial).outcome with
  | none => simp [run, built]
  | some report =>
      simp only [Option.some_ne_none, false_or, Option.some.injEq]
      constructor
      · intro absent
        cases found : (CollisionExpandableBridge.search compress encode levels initial report.state
            (CollisionExpandablePublic.target levels) candidates).hit with
        | none => exact ⟨report, rfl, found⟩
        | some pair =>
            obtain ⟨result, returned, _⟩ := run_returns_on_hit compress choose sound encode injective levels initial candidates
              candidateWidth candidateDomain report built pair.1 pair.2 found
            exact False.elim (absent ⟨result, returned⟩)
      · rintro ⟨other, rfl, empty⟩ ⟨result, returned⟩
        simp [run, built, empty] at returned

theorem source_build_failure_origin (population retries : Nat) (compress : Fin population → Block → Fin population)
    (leftDomain rightDomain : CollisionCounterEncoding.Byte) (levels : Nat) (levelsBound : levels ≤ 12)
    (initial : Fin population)
    (failed : (build compress (CollisionRetryDiamond.scopedChoice population retries compress leftDomain rightDomain)
      levels 0 0 initial).outcome = none) :
    ∃ task < 12, ∃ remaining level state,
      ∀ attempt < retries, (CollisionReliabilityController.sourceAttempt population ∅
        (CollisionReliabilityController.counterDraw population retries task attempt compress state
          (Joux.iterate compress state (CollisionExpandableController.dummy remaining level)) leftDomain rightDomain)).outcome = none := by
  obtain ⟨offset, within, remaining, level, state, empty⟩ := build_failure_origin compress
    (CollisionRetryDiamond.scopedChoice population retries compress leftDomain rightDomain) levels 0 0 initial failed
  exact ⟨offset, by omega, remaining, level, state, by
    simpa only [Nat.zero_add, List.toFinset_nil] using
      (CollisionRetryDiamond.scoped_choice_failure_iff population retries compress leftDomain rightDomain offset [] state
        (Joux.iterate compress state (CollisionExpandableController.dummy remaining level))).mp (by simpa using empty)⟩

end Cryptopals.CollisionRetryExpandable
