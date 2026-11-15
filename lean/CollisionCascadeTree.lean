import CollisionCascadePublic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionCascadeTree

open CollisionJouxController

variable {Output : Type}

structure Scores (Output : Type) where
  values : List Output
  calls : Nat

/-- Evaluate every shared prefix once. Values have the same left-first
order as the generated multicollision paths. -/
def evaluate (compress : Output → Block → Output) : Output → List (Block × Block) → Scores Output
  | initial, [] => ⟨[initial], 0⟩
  | initial, (left, right) :: rest =>
      let first := evaluate compress (compress initial left) rest
      let second := evaluate compress (compress initial right) rest
      ⟨first.values ++ second.values, 2 + first.calls + second.calls⟩

theorem evaluate_values (compress : Output → Block → Output) (initial : Output) (pairs : List (Block × Block)) :
    (evaluate compress initial pairs).values = (JouxFull.paths pairs).map (Joux.iterate compress initial) := by
  induction pairs generalizing initial with
  | nil => rfl
  | cons pair rest ih =>
      rcases pair with ⟨left, right⟩
      simp only [evaluate, ih, JouxFull.paths, List.map_append, List.map_map, Function.comp_def,
        Joux.iterate, List.foldl_cons]
      rfl

theorem evaluate_count (compress : Output → Block → Output) (initial : Output) (pairs : List (Block × Block)) :
    (evaluate compress initial pairs).values.length = 2 ^ pairs.length := by
  rw [evaluate_values, List.length_map, JouxFull.paths_count]

theorem evaluate_work (compress : Output → Block → Output) (initial : Output) (pairs : List (Block × Block)) :
    (evaluate compress initial pairs).calls + 2 = 2 ^ (pairs.length + 1) := by
  induction pairs generalizing initial with
  | nil => rfl
  | cons pair rest ih =>
      rcases pair with ⟨left, right⟩
      have first := ih (compress initial left)
      have second := ih (compress initial right)
      simp only [evaluate, List.length_cons]
      rw [Nat.pow_succ]
      omega

def score (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) : Scores Output :=
  let unpadded := evaluate compress initial pairs
  ⟨unpadded.values.map (fun state => Joux.iterate compress state (padding pairs.length)),
    unpadded.calls + unpadded.values.length * (padding pairs.length).length⟩

theorem score_values (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) :
    (score compress initial padding pairs).values =
      (JouxFull.paths pairs).map (CollisionCascadeController.digest compress initial padding) := by
  change (evaluate compress initial pairs).values.map _ = _
  rw [evaluate_values, List.map_map]
  apply List.map_congr_left
  intro message member
  have length := JouxFull.paths_equal_length pairs message member
  simp only [Function.comp_apply, CollisionCascadeController.digest, Joux.iterate_append, length]

theorem score_count (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) : (score compress initial padding pairs).values.length = 2 ^ pairs.length := by
  rw [score_values, List.length_map, JouxFull.paths_count]

theorem score_work (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) :
    (score compress initial padding pairs).calls + 2 = (2 + (padding pairs.length).length) * 2 ^ pairs.length := by
  have base := evaluate_work compress initial pairs
  rw [Nat.pow_succ] at base
  change (evaluate compress initial pairs).calls + (evaluate compress initial pairs).values.length * _ + 2 = _
  rw [evaluate_count]
  calc
    _ = ((evaluate compress initial pairs).calls + 2) + 2 ^ pairs.length * (padding pairs.length).length := by omega
    _ = 2 ^ pairs.length * 2 + 2 ^ pairs.length * (padding pairs.length).length := by rw [base]
    _ = _ := by rw [Nat.add_mul]; ac_rfl

theorem source_score_work (compress : Output → Block → Output) (initial : Output) (pairs : List (Block × Block)) :
    (score compress initial CollisionCascadePublic.padding pairs).calls + 2 = 3 * 2 ^ pairs.length := by
  simpa only [CollisionCascadePublic.padding_one_block] using score_work compress initial CollisionCascadePublic.padding pairs

theorem zip_graph {Input : Type} (values : List Input) (output : Input → Output) :
    values.zip (values.map output) = values.map (fun value => (value, output value)) := by
  induction values with
  | nil => rfl
  | cons value rest ih => simp only [List.map_cons, List.zip_cons_cons, ih]

def cached (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) : List (List Block × Output) :=
  (JouxFull.paths pairs).zip (score compress initial padding pairs).values

theorem cached_graph (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) :
    cached compress initial padding pairs = (JouxFull.paths pairs).map
      (fun message => (message, CollisionCascadeController.digest compress initial padding message)) := by
  rw [cached, score_values, zip_graph]

theorem cached_distinct (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (pairs : List (Block × Block)) (distinct : (JouxFull.paths pairs).Nodup) :
    (cached compress initial padding pairs).Nodup := by
  rw [cached_graph]
  exact distinct.map (fun _ _ same => congrArg Prod.fst same)

variable [DecidableEq Output]

/-- Cache scanning reads the already evaluated state; it does not invoke
the compression function again for each complete message. -/
def scan (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (encode : Output → Nat) (pairs : List (Block × Block)) :=
  CollisionGeneratedSearch.scan Prod.snd encode (cached compress initial padding pairs)

theorem scan_sound (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (encode : Output → Nat) (injective : Function.Injective encode) (pairs : List (Block × Block))
    (distinct : (JouxFull.paths pairs).Nodup) (left right : List Block × Output) (common : Output)
    (found : (scan compress initial padding encode pairs).hit = some (left, right, common)) :
    left.1 ≠ right.1 ∧ left.1 ∈ JouxFull.paths pairs ∧ right.1 ∈ JouxFull.paths pairs ∧
      CollisionCascadeController.digest compress initial padding left.1 = common ∧
      CollisionCascadeController.digest compress initial padding right.1 = common := by
  obtain ⟨different, firstIn, secondIn, firstValue, secondValue⟩ := CollisionGeneratedSearch.scan_sound Prod.snd encode injective
    _ (cached_distinct compress initial padding pairs distinct) left right common found
  rw [cached_graph] at firstIn secondIn
  obtain ⟨first, firstMember, firstEqual⟩ := List.mem_map.mp firstIn
  obtain ⟨second, secondMember, secondEqual⟩ := List.mem_map.mp secondIn
  have firstMessage : first = left.1 := congrArg Prod.fst firstEqual
  have secondMessage : second = right.1 := congrArg Prod.fst secondEqual
  refine ⟨?_, firstMessage ▸ firstMember, secondMessage ▸ secondMember, ?_, ?_⟩
  · intro same
    exact different (Prod.ext same (firstValue.trans secondValue.symm))
  · simpa only [firstMessage] using (congrArg Prod.snd firstEqual).trans firstValue
  · simpa only [secondMessage] using (congrArg Prod.snd secondEqual).trans secondValue

theorem scan_total [Fintype Output] (compress : Output → Block → Output) (initial : Output) (padding : Nat → List Block)
    (encode : Output → Nat) (injective : Function.Injective encode) (pairs : List (Block × Block))
    (distinct : (JouxFull.paths pairs).Nodup) (enough : Fintype.card Output < 2 ^ pairs.length) :
    ∃ triple, (scan compress initial padding encode pairs).hit = some triple := by
  apply CollisionGeneratedSearch.scan_total Prod.snd encode injective _
    (cached_distinct compress initial padding pairs distinct)
  simpa only [cached_graph, List.length_map, JouxFull.paths_count] using enough

def totalCost (levels : Nat) : Nat := ((List.range levels).map (fun level => 3 * 2 ^ (level + 1) - 2)).sum

theorem total_cost_succ (levels : Nat) :
    totalCost (levels + 1) = totalCost levels + (3 * 2 ^ (levels + 1) - 2) := by
  simp only [totalCost, List.range_succ, List.map_append, List.sum_append, List.map_singleton, List.sum_singleton]

theorem total_cost_exact (levels : Nat) : totalCost levels + 2 * levels + 6 = 6 * 2 ^ levels := by
  induction levels with
  | zero => rfl
  | succ levels ih =>
      have positive := Nat.two_pow_pos levels
      rw [total_cost_succ, Nat.pow_succ]
      omega

theorem total_cost_bound (levels : Nat) : totalCost levels < 6 * 2 ^ levels := by
  have exactCost := total_cost_exact levels
  omega

variable {State : Type} [Fintype State] [DecidableEq State] [Fintype Output]

def Correct (compress : State → Block → State) (initial : State)
    (g : Output → Block → Output) (gInitial : Output) (report : CollisionCascadeController.Report State Output) : Prop :=
  Invariant compress initial report.construction.pairs.length report.construction ∧
    report.left ∈ JouxFull.paths report.construction.pairs ∧ report.right ∈ JouxFull.paths report.construction.pairs ∧
    report.left.flatten ≠ report.right.flatten ∧
    CollisionCascadeController.digest g gInitial CollisionCascadePublic.padding report.left = report.common ∧
    CollisionCascadeController.digest g gInitial CollisionCascadePublic.padding report.right = report.common ∧
    report.scoreWork ≤ totalCost report.construction.pairs.length

/-- Generate cheap-hash pairs and stop at the first successful level.
Every scored level uses the shared tree, including failed earlier levels. -/
def loop (compress : State → Block → State) (encode : State → Nat) (domains : Nat → Byte)
    (g : Output → Block → Output) (gInitial : Output) (gEncode : Output → Nat) :
    Nat → Nat → CollisionJouxController.Report State → Nat → Option (CollisionCascadeController.Report State Output)
  | 0, _, _, _ => none
  | fuel + 1, level, previous, work =>
      match CollisionJouxPrefixes.advance compress encode domains level previous with
      | none => none
      | some next =>
          let scored := scan g gInitial CollisionCascadePublic.padding gEncode next.pairs
          let total := work + (score g gInitial CollisionCascadePublic.padding next.pairs).calls
          match scored.hit with
          | some (left, right, common) => some ⟨next, left.1, right.1, common, total⟩
          | none => loop compress encode domains g gInitial gEncode fuel (level + 1) next total

theorem loop_total (compress : State → Block → State) (encode : State → Nat) (injective : Function.Injective encode)
    (domains : Nat → Byte) (g : Output → Block → Output) (gInitial : Output) (gEncode : Output → Nat)
    (gInjective : Function.Injective gEncode) (initial : State) (fuel level : Nat)
    (previous : CollisionJouxController.Report State) (work : Nat) (valid : Invariant compress initial level previous)
    (paid : work ≤ totalCost level) (positive : 0 < fuel) (enough : Fintype.card Output < 2 ^ (level + fuel))
    (fits : Fintype.card State < 256 ^ 15) :
    ∃ report, loop compress encode domains g gInitial gEncode fuel level previous work = some report ∧
      Correct compress initial g gInitial report ∧ level < report.construction.pairs.length ∧
      report.construction.pairs.length ≤ level + fuel := by
  induction fuel generalizing level previous work with
  | zero => omega
  | succ fuel ih =>
      obtain ⟨next, advanced, nextValid, _⟩ :=
        CollisionJouxPrefixes.advance_total compress encode injective domains initial level previous valid fits
      have nextCount := nextValid.1
      have nextDistinct := generated_messages_distinct compress initial (level + 1) next nextValid
      have price := source_score_work g gInitial next.pairs
      rw [nextCount] at price
      have charged : work + (score g gInitial CollisionCascadePublic.padding next.pairs).calls ≤ totalCost (level + 1) := by
        rw [total_cost_succ]
        omega
      cases hit : (scan g gInitial CollisionCascadePublic.padding gEncode next.pairs).hit with
      | some triple =>
          rcases triple with ⟨left, right, common⟩
          obtain ⟨different, leftIn, rightIn, leftOutput, rightOutput⟩ :=
            scan_sound g gInitial CollisionCascadePublic.padding gEncode gInjective next.pairs nextDistinct left right common hit
          have widths := nextValid.2.2.1
          have byteDifferent : left.1.flatten ≠ right.1.flatten := by
            intro same
            exact different (CollisionByteMessages.flatten_injective 16 (by decide) _ _
              (CollisionByteMessages.paths_uniform_width next.pairs (fun pair member => (widths pair member).2) _ leftIn)
              (CollisionByteMessages.paths_uniform_width next.pairs (fun pair member => (widths pair member).2) _ rightIn) same)
          refine ⟨⟨next, left.1, right.1, common, work + (score g gInitial CollisionCascadePublic.padding next.pairs).calls⟩,
            ?_, ?_, ?_, ?_⟩
          · simp only [loop, advanced, hit]
          · exact ⟨nextCount ▸ nextValid, leftIn, rightIn, byteDifferent, leftOutput, rightOutput, nextCount ▸ charged⟩
          · simpa only using (nextCount ▸ Nat.lt_succ_self level)
          · dsimp
            omega
      | none =>
          by_cases last : fuel = 0
          · subst fuel
            obtain ⟨triple, found⟩ := scan_total g gInitial CollisionCascadePublic.padding gEncode gInjective
              next.pairs nextDistinct (by simpa only [nextCount] using enough)
            rw [hit] at found
            cases found
          · have laterEnough : Fintype.card Output < 2 ^ (level + 1 + fuel) := by
              have reorder : level + 1 + fuel = level + (fuel + 1) := by omega
              rw [reorder]
              exact enough
            obtain ⟨report, returned, correct, lower, upper⟩ :=
              ih (level + 1) next _ nextValid charged (by omega) laterEnough
            exact ⟨report, by simpa only [loop, advanced, hit] using returned, correct, by omega, by omega⟩

def run (compress : State → Block → State) (encode : State → Nat) (domains : Nat → Byte) (initial : State)
    (g : Output → Block → Output) (gInitial : Output) (gEncode : Output → Nat) :=
  loop compress encode domains g gInitial gEncode (Nat.size (Fintype.card Output)) 0 ⟨[], initial, 0⟩ 0

theorem run_total (compress : State → Block → State) (encode : State → Nat) (injective : Function.Injective encode)
    (domains : Nat → Byte) (initial : State) (g : Output → Block → Output) (gInitial : Output) (gEncode : Output → Nat)
    (gInjective : Function.Injective gEncode) (fits : Fintype.card State < 256 ^ 15) :
    ∃ report, run compress encode domains initial g gInitial gEncode = some report ∧
      Correct compress initial g gInitial report ∧ 0 < report.construction.pairs.length ∧
      report.construction.pairs.length ≤ Nat.size (Fintype.card Output) := by
  have positiveCard : 0 < Fintype.card Output := Fintype.card_pos_iff.mpr ⟨gInitial⟩
  have empty : Invariant compress initial 0 (⟨[], initial, 0⟩ : CollisionJouxController.Report State) := by
    simp [Invariant, JouxFull.validPairs, JouxFull.finalState]
  simpa only [run, Nat.zero_add] using loop_total compress encode injective domains g gInitial gEncode gInjective
    initial (Nat.size (Fintype.card Output)) 0 ⟨[], initial, 0⟩ 0 empty (by simp [totalCost])
    (Nat.size_pos.mpr positiveCard) (by simpa using Nat.lt_size_self (Fintype.card Output)) fits

omit [DecidableEq Output] [DecidableEq State] [Fintype Output] in
theorem returned_combined_collision (compress : State → Block → State) (initial : State)
    (g : Output → Block → Output) (gInitial : Output) (report : CollisionCascadeController.Report State Output)
    (correct : Correct compress initial g gInitial report) :
    report.left.flatten ≠ report.right.flatten ∧
      (Joux.iterate compress initial (report.left ++ CollisionCascadePublic.padding report.left.length),
        CollisionCascadeController.digest g gInitial CollisionCascadePublic.padding report.left) =
      (Joux.iterate compress initial (report.right ++ CollisionCascadePublic.padding report.right.length),
        CollisionCascadeController.digest g gInitial CollisionCascadePublic.padding report.right) := by
  rcases correct with ⟨valid, leftIn, rightIn, different, leftOutput, rightOutput, _⟩
  exact ⟨different, Prod.ext (generated_padded_collision compress CollisionCascadePublic.padding initial _
    report.construction valid report.left report.right leftIn rightIn) (leftOutput.trans rightOutput.symm)⟩

omit [DecidableEq Output] [DecidableEq State] [Fintype Output] in
theorem complete_query_bound (compress : State → Block → State) (initial : State)
    (g : Output → Block → Output) (gInitial : Output) (report : CollisionCascadeController.Report State Output)
    (correct : Correct compress initial g gInitial report) :
    report.construction.calls + report.scoreWork + 4 * (report.construction.pairs.length + 1) ≤
      report.construction.pairs.length * (Fintype.card State + 1) +
        6 * 2 ^ report.construction.pairs.length + 4 * (report.construction.pairs.length + 1) := by
  have construction := correct.1.2.2.2.2
  have scoring := correct.2.2.2.2.2.2.trans (Nat.le_of_lt (total_cost_bound report.construction.pairs.length))
  exact Nat.add_le_add_right (Nat.add_le_add construction scoring) _

theorem final_verification_calls (pairs : List (Block × Block)) (left right : List Block)
    (leftIn : left ∈ JouxFull.paths pairs) (rightIn : right ∈ JouxFull.paths pairs) :
    2 * (left ++ CollisionCascadePublic.padding left.length).length +
      2 * (right ++ CollisionCascadePublic.padding right.length).length = 4 * (pairs.length + 1) := by
  simp only [List.length_append, CollisionCascadePublic.padding_one_block,
    JouxFull.paths_equal_length pairs left leftIn, JouxFull.paths_equal_length pairs right rightIn]
  omega

theorem run_returned_correct (compress : State → Block → State) (encode : State → Nat) (injective : Function.Injective encode)
    (domains : Nat → Byte) (initial : State) (g : Output → Block → Output) (gInitial : Output) (gEncode : Output → Nat)
    (gInjective : Function.Injective gEncode) (fits : Fintype.card State < 256 ^ 15)
    (report : CollisionCascadeController.Report State Output)
    (returned : run compress encode domains initial g gInitial gEncode = some report) :
    Correct compress initial g gInitial report := by
  obtain ⟨actual, actualReturned, correct, _⟩ := run_total compress encode injective domains initial g gInitial gEncode gInjective fits
  have equal : actual = report := Option.some.inj (actualReturned.symm.trans returned)
  exact equal ▸ correct

theorem whole_failure_impossible (compress : State → Block → State) (encode : State → Nat) (injective : Function.Injective encode)
    (domains : Nat → Byte) (initial : State) (g : Output → Block → Output) (gInitial : Output) (gEncode : Output → Nat)
    (gInjective : Function.Injective gEncode) (fits : Fintype.card State < 256 ^ 15) :
    ¬ (run compress encode domains initial g gInitial gEncode = none ∨
      ∃ report, run compress encode domains initial g gInitial gEncode = some report ∧ ¬ Correct compress initial g gInitial report) := by
  obtain ⟨report, returned, _, _⟩ := run_total compress encode injective domains initial g gInitial gEncode gInjective fits
  rintro (empty | ⟨other, otherReturned, wrong⟩)
  · rw [returned] at empty
    cases empty
  · exact wrong (run_returned_correct compress encode injective domains initial g gInitial gEncode gInjective fits other otherReturned)

end Cryptopals.CollisionCascadeTree
