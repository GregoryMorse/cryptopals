import TwistManualClient60
import TwistWeightedWork60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistAllWork60
open TwistParameters60 TwistPlan60 TwistComputedEntry60 TwistClient60
open FiniteResidueGroupCompletion BoundedResidueCompletion

theorem sum_bound {α : Type} (values : List α) (cost : α → Nat) (limit : Nat)
    (bounded : ∀ value ∈ values, cost value ≤ limit) :
    (values.map cost).sum ≤ values.length * limit := by
  induction values with
  | nil => simp
  | cons first rest ih =>
      have head := bounded first (by simp)
      have tail := ih (fun value member => bounded value (by simp [member]))
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      nlinarith

def crtFold : List SubgroupCrt57.Congruence → SubgroupCrt57.State → Option SubgroupCrt57.State × Nat
  | [], state => (some state,0)
  | first :: rest, state =>
      match SubgroupCrt57.step state first with
      | none => (none,1)
      | some next =>
          let later := crtFold rest next
          (later.1,later.2+1)

theorem crt_fold_result (inputs : List SubgroupCrt57.Congruence) (state : SubgroupCrt57.State) :
    (crtFold inputs state).1 = SubgroupCrt57.fold inputs state := by
  induction inputs generalizing state with
  | nil => rfl
  | cons first rest ih =>
      cases next : SubgroupCrt57.step state first <;>
        simp only [crtFold, SubgroupCrt57.fold, next, ih] <;> rfl

theorem crt_fold_work (inputs : List SubgroupCrt57.Congruence) (state : SubgroupCrt57.State) :
    (crtFold inputs state).2 ≤ inputs.length := by
  induction inputs generalizing state with
  | nil => exact le_refl _
  | cons first rest ih =>
      cases next : SubgroupCrt57.step state first <;> simp only [crtFold, next, List.length_cons]
      · omega
      · exact Nat.add_le_add_right (ih _) 1

theorem branch_length (inputs selected : List SubgroupCrt57.Congruence)
    (member : selected ∈ SignedCongruenceEnumeration.enumerate inputs) : selected.length = inputs.length := by
  induction inputs generalizing selected with
  | nil =>
      have empty : selected = [] := by simpa only [SignedCongruenceEnumeration.enumerate, List.mem_singleton] using member
      subst selected
      rfl
  | cons first rest ih =>
      obtain ⟨value, _, inMap⟩ := List.mem_flatMap.mp member
      obtain ⟨tail, present, rfl⟩ := List.mem_map.mp inMap
      simpa only [List.length_cons] using congrArg (· + 1) (ih tail present)

def crtWork (inputs : List SubgroupCrt57.Congruence) : Nat :=
  ((SignedCongruenceEnumeration.enumerate inputs).map fun selected => (crtFold selected (0,1)).2).sum

theorem crt_work_bound (inputs : List SubgroupCrt57.Congruence) : crtWork inputs ≤ 2^inputs.length * inputs.length := by
  have all := sum_bound (SignedCongruenceEnumeration.enumerate inputs)
    (fun selected => (crtFold selected (0,1)).2) inputs.length
    (fun selected member => (crt_fold_work selected (0,1)).trans_eq (branch_length inputs selected member))
  exact all.trans (Nat.mul_le_mul_right _ (SignedCongruenceEnumeration.enumerate_length_le inputs))

variable {G A : Type} [AddCommGroup G] [DecidableEq G] [DecidableEq A]

/-- Actual fallback probes, including rejected proposals and failed table
searches. Successful shortcut branches incur no fallback-table charge. -/
def attemptProbes (split : Bool) (hash : G → Nat) (params : Parameters G A) (point : G) (residue : Nat)
    (proposal : Option Nat) : Nat :=
  if point - residue • params.base = 0 then 0 else
    if point - residue • params.base = params.modulus • params.base ∧ verifies params (residue + params.modulus) = true then 0
    else match proposed params residue proposal with
      | some _ => 0
      | none => (TwistManualCompletion60.tableCount split hash (params.modulus • params.base)
          (point - residue • params.base) (upper params.limit params.modulus residue)).probes

theorem attempt_probe_bound (split : Bool) (hash : G → Nat) (params : Parameters G A) (point : G) (residue : Nat)
    (proposal : Option Nat) :
    attemptProbes split hash params point residue proposal ≤ 8*(Nat.sqrt (upper params.limit params.modulus residue)+1)^2 := by
  unfold attemptProbes
  split
  · exact Nat.zero_le _
  · split
    · exact Nat.zero_le _
    · cases found : proposed params residue proposal
      · exact Nat.le_of_lt (TwistManualCompletion60.table_probe_bound _ _ _ _ _)
      · exact Nat.zero_le _

abbrev Point := TwistCompletion60.CPoint

noncomputable def pairWork (split : Bool) (hash : Point → Nat) (params : Parameters Point (Option Nat))
    (jump : Point → Nat) (tameFuel wildFuel : Nat) (pair : Point × Nat) : Nat :=
  (CompleteIntervalWalk.trial (Multiplicative.ofAdd (params.modulus • params.base))
    (Multiplicative.ofAdd (pair.1 - pair.2 • params.base)) (fun value => jump value.toAdd)
    0 (upper params.limit params.modulus pair.2) tameFuel wildFuel).2 +
      attemptProbes split hash params pair.1 pair.2
        (proposal params.modulus jump tameFuel wildFuel pair.1 pair.2)

theorem maximum_width (residue : Nat) :
    Nat.sqrt (upper baseOrder (modulus referenceCount) residue)+1 ≤ 886434 := by
  rw [reference_modulus]
  exact ConcreteCanonicalResidueCompletion.maximum_width residue

theorem table_capacity (residue : Nat) :
    let width := (ManualIntegerSquareRoot.manual (upper baseOrder (modulus referenceCount) residue)).1+1
    width ≤ 886434 ∧ (BoundedTableCapacity.constructor width).1 < 3545736 ∧
      (BoundedTableCapacity.constructor width).1 < 2^31 := by
  dsimp only
  rw [ManualIntegerSquareRoot.manual_exact]
  have width := maximum_width residue
  have capacity := BoundedTableCapacity.capacity_lt_four_width
    (Nat.sqrt (upper baseOrder (modulus referenceCount) residue)+1) (by omega)
  exact ⟨width, by nlinarith, by nlinarith⟩

theorem pair_work_bound (split : Bool) (hash : Point → Nat) (params : Parameters Point (Option Nat))
    (jump : Point → Nat) (tameFuel wildFuel : Nat) (pair : Point × Nat)
    (limit : params.limit = baseOrder) (stride : params.modulus = modulus referenceCount) :
    pairWork split hash params jump tameFuel wildFuel pair ≤ tameFuel + wildFuel + 8*886434^2 := by
  have walk := CompleteIntervalWalk.trial_cost_le (Multiplicative.ofAdd (params.modulus • params.base))
    (Multiplicative.ofAdd (pair.1 - pair.2 • params.base)) (fun value => jump value.toAdd)
    0 (upper params.limit params.modulus pair.2) tameFuel wildFuel
  have probes := attempt_probe_bound split hash params pair.1 pair.2
    (proposal params.modulus jump tameFuel wildFuel pair.1 pair.2)
  have width := maximum_width pair.2
  have priced : attemptProbes split hash params pair.1 pair.2
      (proposal params.modulus jump tameFuel wildFuel pair.1 pair.2) ≤ 8*886434^2 := by
    apply probes.trans
    rw [limit, stride]
    nlinarith
  unfold pairWork
  exact Nat.add_le_add walk priced

noncomputable def finishReport (split : Bool) (hash : Point → Nat) (stride publicCoordinate : Nat)
    (residues : List Nat) (parity : Option Nat) (jump : Point → Nat) (tameFuel wildFuel : Nat) :
    Option Nat × (Nat × Nat) := by
  classical
  exact parity.elim (none,(0,0)) fun bit =>
    match TwistCompletion60.publicInput publicCoordinate with
    | none => (if bit = 0 then some 0 else none,(0,0))
    | some input =>
        let params := CanonicalResidueCompletion.parameters field (-95051) 11279326
          ConcreteCanonicalResidueCompletion.base baseOrder stride input
        let points := CanonicalPointSigns.points field (-95051) 11279326 input
        let weighted := TwistWeightedWork60.scan
          (fun pair => TwistManualCompletion60.attempt split hash params pair.1 pair.2
            (proposal stride jump tameFuel wildFuel pair.1 pair.2))
          (pairWork split hash params jump tameFuel wildFuel) (pairs points residues)
        (weighted.1.bind (fun candidate => CrossOrderSignSeparation.select baseOrder candidate bit),weighted.2)

theorem finish_report_result (split : Bool) (hash : Point → Nat) (stride publicCoordinate : Nat)
    (residues : List Nat) (parity : Option Nat) (jump : Point → Nat) (tameFuel wildFuel : Nat) :
    (finishReport split hash stride publicCoordinate residues parity jump tameFuel wildFuel).1 =
      TwistManualCompletion60.finish split hash stride publicCoordinate residues parity (proposal stride jump tameFuel wildFuel) := by
  classical
  cases parity with
  | none => rfl
  | some bit =>
      cases inputEq : TwistCompletion60.publicInput publicCoordinate with
      | none => simp only [finishReport, TwistManualCompletion60.finish, inputEq, Option.elim_some, Option.bind_some]
      | some input =>
          simp only [finishReport, TwistManualCompletion60.finish, inputEq, Option.elim_some, Option.bind_some,
            TwistManualCompletion60.search, TwistWeightedWork60.answer]

theorem finish_report_bound (split : Bool) (hash : Point → Nat) (publicCoordinate : Nat)
    (residues : List Nat) (parity : Option Nat) (jump : Point → Nat) (tameFuel wildFuel : Nat) :
    (finishReport split hash (modulus referenceCount) publicCoordinate residues parity jump tameFuel wildFuel).2.1 ≤ 2*residues.length ∧
    (finishReport split hash (modulus referenceCount) publicCoordinate residues parity jump tameFuel wildFuel).2.2 ≤
      2*residues.length * (tameFuel+wildFuel+8*886434^2) := by
  classical
  cases parity with
  | none => exact ⟨Nat.zero_le _, Nat.zero_le _⟩
  | some bit =>
      cases inputEq : TwistCompletion60.publicInput publicCoordinate with
      | none => simp only [finishReport, inputEq, Option.elim_some]; exact ⟨Nat.zero_le _, Nat.zero_le _⟩
      | some input =>
          let params := CanonicalResidueCompletion.parameters field (-95051) 11279326
            ConcreteCanonicalResidueCompletion.base baseOrder (modulus referenceCount) input
          let points := CanonicalPointSigns.points field (-95051) 11279326 input
          let test := fun pair : Point × Nat => TwistManualCompletion60.attempt split hash params pair.1 pair.2
            (proposal (modulus referenceCount) jump tameFuel wildFuel pair.1 pair.2)
          let cost := pairWork split hash params jump tameFuel wildFuel
          have attempts := (TwistWeightedWork60.attempts test cost (pairs points residues)).trans_le
            (BoundedSearchBudget.first_some_count_le test (pairs points residues))
          have work := TwistWeightedWork60.work_bound test cost (pairs points residues)
            (tameFuel+wildFuel+8*886434^2)
            (fun pair _ => pair_work_bound split hash params jump tameFuel wildFuel pair rfl rfl)
          have lengths : (pairs points residues).length ≤ 2*residues.length := by
            rw [pairs_length]
            exact Nat.mul_le_mul_right _ (CanonicalPointSigns.points_length_le field (-95051) 11279326 input)
          simp only [finishReport, inputEq, Option.elim_some]
          exact ⟨attempts.trans lengths, work.trans (Nat.mul_le_mul_right _ lengths)⟩

structure ReadoutReport where
  answer : Option Nat
  tagComparisons : Nat
  crtSteps : Nat
  filterComparisons : Nat
  dedupBudget : Nat
  attempts : Nat
  walkUpdatesAndTableProbes : Nat

variable {Ω Key Tag : Type} [DecidableEq Tag]

noncomputable def readoutReport (split : Bool) (hash : Point → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : Point → Nat) (tameFuel wildFuel : Nat) : ReadoutReport :=
  let first := TwistReadoutScan60.collect (candidates derive mac sample prepared) observed.small (orders count)
  match first.1 with
  | none => ⟨none,first.2,0,0,0,0,0⟩
  | some inputs =>
      let values := SignedCrtRepresentatives.rawRepresentatives inputs
      let matching := values.filter fun value =>
        decide (TwistCombined60.tags derive mac sample count prepared value = observed.combined)
      let retained := TwistCorrelation60.distinct matching
      let parity := TwistParityTags60.classify (fun value input => derive value 1 input)
        (fun value key => mac value 1 key) sample observed.parity
      let finished := finishReport split hash (modulus count) publicCoordinate retained parity jump tameFuel wildFuel
      ⟨finished.1,first.2,crtWork inputs,values.length,TwistCorrelation60.distinctWork matching,
        finished.2.1,finished.2.2⟩

theorem readout_report_result (split : Bool) (hash : Point → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : Point → Nat) (tameFuel wildFuel : Nat) :
    (readoutReport split hash derive mac sample count prepared observed publicCoordinate jump tameFuel wildFuel).answer =
      TwistManualClient60.readout split hash derive mac sample count prepared observed publicCoordinate jump tameFuel wildFuel := by
  cases first : (TwistReadoutScan60.collect (candidates derive mac sample prepared) observed.small (orders count)).1 with
  | none => simp only [readoutReport, TwistManualClient60.readout, first]
  | some inputs =>
      simp only [readoutReport, TwistManualClient60.readout, first, finish_report_result, TwistCombined60.filter]

/-- An all-outcomes bound: wrong tags can stop early or retain every branch.
Neither favorable hashing nor successful combined narrowing is assumed. -/
theorem readout_report_bound (split : Bool) (hash : Point → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (prepared : Prepared) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : Point → Nat) (tameFuel wildFuel : Nat) :
    let report := readoutReport split hash derive mac sample referenceCount prepared observed publicCoordinate jump tameFuel wildFuel
    report.tagComparisons ≤ 1417913 ∧ report.crtSteps ≤ 896 ∧ report.filterComparisons ≤ 128 ∧
      report.dedupBudget ≤ 16384 ∧ report.attempts ≤ 256 ∧
      report.walkUpdatesAndTableProbes ≤ 256*(tameFuel+wildFuel+8*886434^2) := by
  have scan := TwistReadoutScan60.collection_work (candidates derive mac sample prepared) observed.small (orders referenceCount)
  have scanSize : ((orders referenceCount).map TwistReadoutScan60.halfBudget).sum = 1417913 := by
    rw [reference_orders]
    decide +kernel
  rw [scanSize] at scan
  cases first : (TwistReadoutScan60.collect (candidates derive mac sample prepared) observed.small (orders referenceCount)).1 with
  | none =>
      simp only [readoutReport, first]
      exact ⟨scan, by omega, by omega, by omega, by omega, Nat.zero_le _⟩
  | some inputs =>
      have length := TwistReadoutScan60.collected_length (candidates derive mac sample prepared) observed.small
        (orders referenceCount) inputs first
      rw [readout_sizes.1] at length
      have crt := crt_work_bound inputs
      rw [length] at crt
      have branches := SignedCrtRepresentatives.raw_count_le inputs
      rw [length] at branches
      let values := SignedCrtRepresentatives.rawRepresentatives inputs
      let matching := values.filter fun value =>
        decide (TwistCombined60.tags derive mac sample referenceCount prepared value = observed.combined)
      have matchingLength : matching.length ≤ values.length := List.length_filter_le _ _
      have retainedLength := (TwistCorrelation60.distinct_length matching).trans matchingLength
      have dedup := TwistCorrelation60.distinct_work matching
      have finishBound := finish_report_bound split hash publicCoordinate (TwistCorrelation60.distinct matching)
        (TwistParityTags60.classify (fun value input => derive value 1 input)
          (fun value key => mac value 1 key) sample observed.parity) jump tameFuel wildFuel
      change values.length ≤ 2^7 at branches
      change (TwistCorrelation60.distinct matching).length ≤ values.length at retainedLength
      simp only [readoutReport, first]
      refine ⟨scan, by simpa only [Nat.reducePow, Nat.reduceMul] using crt,
        by simpa only [Nat.reducePow] using branches, ?_, ?_, ?_⟩
      · change TwistCorrelation60.distinctWork matching ≤ 16384
        nlinarith
      · exact finishBound.1.trans (by nlinarith)
      · exact finishBound.2.trans (Nat.mul_le_mul_right _ (by nlinarith))

/-- Counter and source costs are separate units from the readout vector.
Both original admission attempts and generated exact-count fallback remain
charged. Sampler width is a cost premise only, never a recovery premise. -/
theorem computed_entry_work (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (widths : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (field-3)) :
    (TwistOrder60.baseReport accelerated template rounds cap tables).work +
      (TwistOrder60.baseReport accelerated template rounds cap tables).retained ≤
        TwistOrder60.budget accelerated template rounds cap ∧
    (prepare (TwistOrder60.twistCount accelerated template rounds cap tables)).2 ≤ 1034 :=
  ⟨TwistOrder60.base_count_work accelerated template rounds cap tables widths,
    (prepare_computed accelerated template rounds cap tables).2⟩

end Cryptopals.TwistAllWork60
