import TwistService60
import TwistAllWork60
import TwistUniformFunctionModel60

set_option autoImplicit false
set_option Elab.async false

/-! One mathematical result for the computed count, the manual client,
all terminal outcomes and an all-outcomes work vector. The finite KDF/MAC
laws are explicit premises; this theorem does not assert them for a
particular deterministic implementation. -/
namespace Cryptopals.TwistWholeMath60

open TwistParameters60 TwistPlan60 TwistComputedEntry60 TwistClient60

variable {Omega Key Tag : Type} [Fintype Omega] [DecidableEq Omega]
  [DecidableEq Key] [DecidableEq Tag]

noncomputable def report (split : Bool) (hash : TwistCompletion60.CPoint -> Nat)
    (derive : Omega -> Nat -> Nat -> Key) (mac : Omega -> Nat -> Key -> Tag)
    (secret : Nat) (sample : Omega) (jump : TwistCompletion60.CPoint -> Nat)
    (tameFuel wildFuel : Nat) : TwistAllWork60.ReadoutReport :=
  TwistAllWork60.readoutReport split hash derive mac sample referenceCount normal
    (response derive mac sample referenceCount normal secret)
    (ProjectiveIntegerLadder.ladder field 534 4 secret width)
    jump tameFuel wildFuel

noncomputable def bad (split : Bool) (hash : TwistCompletion60.CPoint -> Nat)
    (derive : Omega -> Nat -> Nat -> Key) (mac : Omega -> Nat -> Key -> Tag)
    (secret : Nat) (jump : TwistCompletion60.CPoint -> Nat)
    (tameFuel wildFuel : Nat) : Finset Omega := by
  classical
  exact Finset.univ.filter fun sample =>
    (report split hash derive mac secret sample jump tameFuel wildFuel).answer ≠ some secret

omit [Fintype Omega] [DecidableEq Omega] [DecidableEq Key] in
theorem report_result (split : Bool) (hash : TwistCompletion60.CPoint -> Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Omega -> Nat -> Nat -> Key) (mac : Omega -> Nat -> Key -> Tag)
    (secret : Nat) (sample : Omega) (jump : TwistCompletion60.CPoint -> Nat)
    (tameFuel wildFuel : Nat) :
    (report split hash derive mac secret sample jump tameFuel wildFuel).answer =
      TwistManualClient60.experiment split hash accelerated template rounds cap tables
        derive mac secret sample jump tameFuel wildFuel := by
  calc
    (report split hash derive mac secret sample jump tameFuel wildFuel).answer =
        TwistManualClient60.readout split hash derive mac sample referenceCount normal
          (response derive mac sample referenceCount normal secret)
          (ProjectiveIntegerLadder.ladder field 534 4 secret width)
          jump tameFuel wildFuel := by
            exact TwistAllWork60.readout_report_result split hash derive mac sample
              referenceCount normal (response derive mac sample referenceCount normal secret)
              (ProjectiveIntegerLadder.ladder field 534 4 secret width)
              jump tameFuel wildFuel
    _ = TwistClient60.readout derive mac sample referenceCount normal
          (response derive mac sample referenceCount normal secret)
          (ProjectiveIntegerLadder.ladder field 534 4 secret width)
          jump tameFuel wildFuel := by
            exact TwistManualClient60.readout_reference split hash derive mac sample
              referenceCount normal (response derive mac sample referenceCount normal secret)
              (ProjectiveIntegerLadder.ladder field 534 4 secret width)
              jump tameFuel wildFuel
    _ = TwistManualClient60.experiment split hash accelerated template rounds cap tables
          derive mac secret sample jump tameFuel wildFuel := by
            exact (TwistManualClient60.experiment_reference split hash accelerated template
              rounds cap tables derive mac secret sample jump tameFuel wildFuel).symm

omit [DecidableEq Omega] [DecidableEq Key] in
theorem bad_eq_whole_failure (split : Bool) (hash : TwistCompletion60.CPoint -> Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Omega -> Nat -> Nat -> Key) (mac : Omega -> Nat -> Key -> Tag)
    (secret : Nat) (jump : TwistCompletion60.CPoint -> Nat)
    (tameFuel wildFuel : Nat) :
    bad split hash derive mac secret jump tameFuel wildFuel =
      TwistService60.wholeFailure split hash accelerated template rounds cap tables
        derive mac secret jump tameFuel wildFuel := by
  apply Finset.ext
  intro sample
  simp only [bad, TwistService60.wholeFailure, Finset.mem_filter,
    Finset.mem_univ, true_and]
  rw [report_result split hash accelerated template rounds cap tables]

omit [Fintype Omega] [DecidableEq Omega] [DecidableEq Key] in
theorem report_work (split : Bool) (hash : TwistCompletion60.CPoint -> Nat)
    (derive : Omega -> Nat -> Nat -> Key) (mac : Omega -> Nat -> Key -> Tag)
    (secret : Nat) (sample : Omega) (jump : TwistCompletion60.CPoint -> Nat)
    (tameFuel wildFuel : Nat) :
    let r := report split hash derive mac secret sample jump tameFuel wildFuel
    r.tagComparisons ≤ 1417913 ∧ r.crtSteps ≤ 896 ∧
      r.filterComparisons ≤ 128 ∧ r.dedupBudget ≤ 16384 ∧
      r.attempts ≤ 256 ∧
      r.walkUpdatesAndTableProbes ≤ 256*(tameFuel+wildFuel+8*886434^2) := by
  simpa only [report] using
    (TwistAllWork60.readout_report_bound split hash derive mac sample normal
      (response derive mac sample referenceCount normal secret)
      (ProjectiveIntegerLadder.ladder field 534 4 secret width)
      jump tameFuel wildFuel)

theorem whole_math_result (split : Bool) (hash : TwistCompletion60.CPoint -> Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Omega -> Nat -> Nat -> Key) (mac : Omega -> Nat -> Key -> Tag)
    (secret : Nat) (within : secret < baseOrder)
    (jump : TwistCompletion60.CPoint -> Nat) (tameFuel wildFuel : Nat)
    (kdfLaw : ∀ query ∈ TwistService60.queries, ∀ left < field,
      ∀ right < field, left ≠ right ->
      (Finset.univ.filter (fun sample =>
        derive sample query left = derive sample query right)).card * 2^256 ≤
          Fintype.card Omega)
    (macLaw : ∀ query ∈ TwistService60.queries, ∀ left < field,
      ∀ right < field, left ≠ right ->
      (Finset.univ.filter (fun sample =>
        derive sample query left ≠ derive sample query right ∧
          mac sample query (derive sample query left) =
            mac sample query (derive sample query right))).card * 2^256 ≤
              Fintype.card Omega)
    (widths : ∀ round index,
      (tables round index).length = SEAEntrySamplerWork.width (field-3)) :
    (bad split hash derive mac secret jump tameFuel wildFuel).card * 2^128 ≤
      Fintype.card Omega ∧
    (∀ sample : Omega, let r := report split hash derive mac secret sample jump tameFuel wildFuel
      r.answer = TwistManualClient60.experiment split hash accelerated template
        rounds cap tables derive mac secret sample jump tameFuel wildFuel ∧
      r.tagComparisons ≤ 1417913 ∧ r.crtSteps ≤ 896 ∧
      r.filterComparisons ≤ 128 ∧ r.dedupBudget ≤ 16384 ∧
      r.attempts ≤ 256 ∧
      r.walkUpdatesAndTableProbes ≤ 256*(tameFuel+wildFuel+8*886434^2)) ∧
    ((TwistOrder60.baseReport accelerated template rounds cap tables).work +
        (TwistOrder60.baseReport accelerated template rounds cap tables).retained ≤
          TwistOrder60.budget accelerated template rounds cap ∧
      (prepare (TwistOrder60.twistCount accelerated template rounds cap tables)).2 ≤ 1034) := by
  refine ⟨?_, ?_, TwistAllWork60.computed_entry_work accelerated template rounds cap tables widths⟩
  · rw [bad_eq_whole_failure split hash accelerated template rounds cap tables]
    exact TwistService60.whole_count_bound split hash accelerated template rounds cap tables
      derive mac secret within jump tameFuel wildFuel kdfLaw macLaw
  · intro sample
    exact ⟨report_result split hash accelerated template rounds cap tables derive mac
      secret sample jump tameFuel wildFuel,
      report_work split hash derive mac secret sample jump tameFuel wildFuel⟩


/-- The finite two-stage uniform-function model discharges both pair laws.
This is a distributional model, not an assertion about a fixed hash program. -/
theorem uniform_whole_math_result (split : Bool)
    (hash : TwistCompletion60.CPoint -> Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (secret : Nat) (within : secret < baseOrder)
    (jump : TwistCompletion60.CPoint -> Nat) (tameFuel wildFuel : Nat)
    (widths : ∀ round index,
      (tables round index).length = SEAEntrySamplerWork.width (field-3)) :
    let derive := TwistUniformFunctionModel60.uniformDerive field
    let mac := TwistUniformFunctionModel60.uniformTag field
    (bad split hash derive mac secret jump tameFuel wildFuel).card * 2^128 ≤
      Fintype.card (TwistUniformFunctionModel60.UniformSample field) ∧
    (∀ sample : TwistUniformFunctionModel60.UniformSample field,
      let r := report split hash derive mac secret sample jump tameFuel wildFuel
      r.answer = TwistManualClient60.experiment split hash accelerated template
        rounds cap tables derive mac secret sample jump tameFuel wildFuel ∧
      r.tagComparisons ≤ 1417913 ∧ r.crtSteps ≤ 896 ∧
      r.filterComparisons ≤ 128 ∧ r.dedupBudget ≤ 16384 ∧
      r.attempts ≤ 256 ∧
      r.walkUpdatesAndTableProbes ≤ 256*(tameFuel+wildFuel+8*886434^2)) ∧
    ((TwistOrder60.baseReport accelerated template rounds cap tables).work +
        (TwistOrder60.baseReport accelerated template rounds cap tables).retained ≤
          TwistOrder60.budget accelerated template rounds cap ∧
      (prepare (TwistOrder60.twistCount accelerated template rounds cap tables)).2 ≤ 1034) := by
  let derive := TwistUniformFunctionModel60.uniformDerive field
  let mac := TwistUniformFunctionModel60.uniformTag field
  have kdfLaw : ∀ query ∈ TwistService60.queries, ∀ left < field,
      ∀ right < field, left ≠ right ->
      (Finset.univ.filter (fun sample =>
        derive sample query left = derive sample query right)).card * 2^256 ≤
          Fintype.card (TwistUniformFunctionModel60.UniformSample field) := by
    intro query _ left leftBound right rightBound different
    exact TwistUniformFunctionModel60.kdf_pair_count_256 field query left right
      leftBound rightBound different
  have macLaw : ∀ query ∈ TwistService60.queries, ∀ left < field,
      ∀ right < field, left ≠ right ->
      (Finset.univ.filter (fun sample =>
        derive sample query left ≠ derive sample query right ∧
          mac sample query (derive sample query left) =
            mac sample query (derive sample query right))).card * 2^256 ≤
              Fintype.card (TwistUniformFunctionModel60.UniformSample field) := by
    intro query _ left leftBound right rightBound different
    exact TwistUniformFunctionModel60.tag_pair_count_256 field query left right
  exact whole_math_result split hash accelerated template rounds cap tables
    derive mac secret within jump tameFuel wildFuel kdfLaw macLaw widths

end Cryptopals.TwistWholeMath60
