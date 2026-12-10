import Fault66CurvePriorStateMixture
import Fault66DirectSampledTrace
import Fault66GoodIndexMembership

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option linter.constructorNameAsVariable false

/-! Relate the curve's counted good accepted-table/output assignments to
the exact scalar and choice index consumed by the direct finite host trace.
The source distribution and real SHA implementation remain separate. -/
namespace Cryptopals.Fault66LiftedGoodHostIndex

attribute [local irreducible] Finset.univ

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66JointTableMeasure
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66GoodIndexMembership
open Cryptopals.Fault66DirectChoiceTree

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev keyBound :=
  Cryptopals.Fault66UniformScalarSampler.scalarBound

/-- Membership in one key's accepted-table fiber selects that same key in
    the concrete first-accepted-word sampler. -/
theorem sampled_key_of_key_table (table : RawTable)
    (key : Fin keyBound) (member : table ∈ keyTables key) :
    sampledKey table = key := by
  have selected : Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (List.ofFn table) = some (rawOfKey key) := by
    exact key_tables_select_raw key table member
  have predicates : goodRaw = good := by
    change (fun raw : Fin (2 * 2 ^ 124) =>
      decide (raw.val % (2 * 2 ^ 124) < keyBound)) = good
    funext raw
    simp only [good, Nat.mod_eq_of_lt raw.isLt]
  have chosen : chosenRaw table = some (rawOfKey key) := by
    simpa only [chosenRaw, ← predicates] using selected
  apply Fin.ext
  simpa only [rawOfKey] using
    sampled_key_matches_first_good table (rawOfKey key) chosen

/-- Open the counted event into its accepted scalar table and good full
    output function without enumerating either enormous finite space. -/
theorem lifted_good_decomposes (frame : SourceFrame)
    (Event : World → Prop) (table : RawTable) (world : World)
    (member : (table, world) ∈ liftedFreshGood frame Event) :
    ∃ key : Fin keyBound,
      key ∉ priorCollisions frame ∧ table ∈ keyTables key ∧
        ∃ witnessed : Cryptopals.Fault66AdaptiveFreshEvent.EventFunctions Event,
          witnessed.val = world ∧
            witnessed ∈ candidateGoodWorlds frame Event key := by
  change (table, world) ∈
    eventFunctionLift Event (freshGood frame Event) at member
  obtain ⟨witnessed, worldEq, inGood⟩ :=
    event_function_lift_member Event (freshGood frame Event)
      table world member
  obtain ⟨key, fresh, keyTable, keyWorld⟩ :=
    fresh_good_member frame Event table witnessed inGood
  exact ⟨key, fresh, keyTable, witnessed, worldEq, keyWorld⟩

/-- Every counted good table/full-function pair is the same stopping index
    that the direct host construction obtains from its first accepted word. -/
theorem lifted_good_host_index_stops (frame : SourceFrame)
    (Event : World → Prop) (table : RawTable) (world : World)
    (member : (table, world) ∈ liftedFreshGood frame Event) :
    sourceKeep frame (hostIndex frame (sampledKey table) world) = false := by
  classical
  obtain ⟨key, fresh, keyTable, witnessed, worldEq, goodWorld⟩ :=
    lifted_good_decomposes frame Event table world member
  have sampledEq : sampledKey table = key :=
    sampled_key_of_key_table table key keyTable
  obtain ⟨assignment, assignmentEq⟩ :=
    candidate_good_world_assignment frame Event key witnessed goodWorld
  let goodChoice : FreshGoodChoice frame.known (fullBits frame)
      frame.targeted (priorCollisions frame) :=
    ⟨⟨key, fresh⟩, assignment⟩
  have stop := included_good_stops frame.known (fullBits frame)
    frame.targeted (priorCollisions frame) goodChoice
  have indexEq :
      hostIndex frame (sampledKey table) world =
        (Fintype.equivFin (FullChoice frame.known
          (fullBits frame) frame.targeted))
          (includeGood frame.known (fullBits frame)
            frame.targeted (priorCollisions frame) goodChoice) := by
    change (Fintype.equivFin (FullChoice frame.known
      (fullBits frame) frame.targeted))
        (⟨sampledKey table, fun input => world input.val⟩ :
          FullChoice frame.known (fullBits frame) frame.targeted) = _
    rw [sampledEq]
    have choiceEq :
        (⟨key, fun input => world input.val⟩ :
          FullChoice frame.known (fullBits frame) frame.targeted) =
        includeGood frame.known (fullBits frame)
          frame.targeted (priorCollisions frame) goodChoice := by
      change (⟨key, fun input => world input.val⟩ :
        FullChoice frame.known (fullBits frame) frame.targeted) =
        ⟨key, assignment.val⟩
      have restricted :
          (fun input : Cryptopals.Fault66ActualPairOutcomeCount.PairInput
            (Cryptopals.Fault66JointSourceTrialMass.clearInputs
              frame.known (fullBits frame) frame.targeted key)
            (Cryptopals.Fault66JointSourceTrialMass.targetInput
              frame.known frame.targeted key) => world input.val) =
            assignment.val := by
        funext input
        exact (congrArg (fun output : World => output input.val)
          worldEq).symm.trans (congrFun assignmentEq input).symm
      exact congrArg (fun output =>
        (⟨key, output⟩ : FullChoice frame.known
          (fullBits frame) frame.targeted)) restricted
    exact congrArg (Fintype.equivFin
      (FullChoice frame.known (fullBits frame) frame.targeted)) choiceEq
  change continues frame.known (fullBits frame) frame.targeted
    (priorCollisions frame) (hostIndex frame (sampledKey table) world) = false
  rw [indexEq]
  exact stop

/-- The next choice after any strict prefix of a constructed host trace is
    computed from the frame, key and shared output function at that prefix. -/
theorem host_trace_prefix_next
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin keyBound) (outputs : World)
    (remaining : Nat) (past path : List Nat)
    (short : path.length < remaining)
    (hPrefix : ∃ tail,
      hostTrace frames keys outputs remaining past = path ++ tail) :
    ∃ tail,
      hostTrace frames keys outputs remaining past =
        path ++
          (hostIndex (frames (past ++ path))
            (keys (past ++ path)) outputs).val :: tail := by
  induction path generalizing remaining past with
  | nil =>
      cases remaining with
      | zero => omega
      | succ previous =>
          refine ⟨hostTrace frames keys outputs previous
            (past ++ [(hostIndex (frames past) (keys past) outputs).val]), ?_⟩
          simp [hostTrace]
          rw [List.append_nil]
  | cons first rest ih =>
      cases remaining with
      | zero => omega
      | succ previous =>
          let head := hostIndex (frames past) (keys past) outputs
          obtain ⟨suffix, equal⟩ := hPrefix
          have firstEq : head.val = first := by
            change head.val :: hostTrace frames keys outputs previous
              (past ++ [head.val]) =
                first :: (rest ++ suffix) at equal
            exact (List.cons.inj equal).1
          have tailPrefix : ∃ suffix,
              hostTrace frames keys outputs previous (past ++ [first]) =
                rest ++ suffix := by
            refine ⟨suffix, ?_⟩
            change head.val :: hostTrace frames keys outputs previous
              (past ++ [head.val]) =
                first :: (rest ++ suffix) at equal
            simpa only [firstEq, List.cons.injEq, true_and] using equal
          obtain ⟨tail, tailEq⟩ :=
            ih previous (past ++ [first]) (by simpa using short) tailPrefix
          refine ⟨tail, ?_⟩
          change head.val :: hostTrace frames keys outputs previous
            (past ++ [head.val]) =
              first :: rest ++
                (hostIndex (frames (past ++ first :: rest))
                  (keys (past ++ first :: rest)) outputs).val :: tail
          rw [firstEq, tailEq]
          simp [List.append_assoc]
          have pathEq : past ++ [first] ++ rest =
              past ++ first :: rest := by simp [List.append_assoc]
          rw [pathEq]

/-- A counted good pair at a reached strict prefix produces a concrete
    successful child in the constructed bounded host trace. -/
theorem counted_good_host_child
    (frames : List Nat → SourceFrame)
    (tables : List Nat → RawTable)
    (world : World) (Event : List Nat → World → Prop)
    (history : List Nat)
    (short : history.length <
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage)
    (reached : ∃ tail,
      hostTrace frames (fun prior => sampledKey (tables prior)) world
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] =
          history ++ tail)
    (goodTable : (tables history, world) ∈
      liftedFreshGood (frames history) (Event history)) :
    ∃ choice : Fin (choices frames history),
      keep frames history choice.val = false ∧
        ∃ tail,
          hostTrace frames (fun prior => sampledKey (tables prior)) world
            Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] =
              history ++ choice.val :: tail := by
  let keys : List Nat → Fin keyBound :=
    fun prior => sampledKey (tables prior)
  let index := hostIndex (frames history) (keys history) world
  have stop : sourceKeep (frames history) index = false := by
    exact lifted_good_host_index_stops (frames history) (Event history)
      (tables history) world goodTable
  obtain ⟨tail, next⟩ := host_trace_prefix_next frames keys world
    Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
    [] history short reached
  have inRange : index.val < choices frames history := by
    simpa only [choices] using index.isLt
  let choice : Fin (choices frames history) := ⟨index.val, inRange⟩
  refine ⟨choice, ?_, tail, ?_⟩
  · rw [keep_at_index frames history choice]
    have same :
        (⟨choice.val, by simpa only [choices] using choice.isLt⟩ :
          Fin (sourceChoices (frames history))) = index := Fin.ext rfl
    simpa only [same] using stop
  · simpa only [List.nil_append, keys, index, choice] using next

end Cryptopals.Fault66LiftedGoodHostIndex
