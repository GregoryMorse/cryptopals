import TwistClient60
import TwistManualCompletion60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistManualClient60
open TwistParameters60 TwistPlan60 TwistComputedEntry60 TwistClient60

variable {Ω Key Tag : Type} [DecidableEq Tag]

/-- Manual source-shaped completion replaces only the reference fallback.
The two alternatives differ in table layout, not the returned scalar. -/
noncomputable def readout (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  match (TwistReadoutScan60.collect (candidates derive mac sample prepared) observed.small (orders count)).1 with
  | none => none
  | some inputs =>
      let values := SignedCrtRepresentatives.rawRepresentatives inputs
      let retained := TwistCombined60.filter derive mac sample count prepared observed.combined values
      let parity := TwistParityTags60.classify (fun value input => derive value 1 input)
        (fun value key => mac value 1 key) sample observed.parity
      TwistManualCompletion60.finish split hash (modulus count) publicCoordinate retained parity
        (proposal (modulus count) jump tameFuel wildFuel)

theorem readout_reference (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    readout split hash derive mac sample count prepared observed publicCoordinate jump tameFuel wildFuel =
      TwistClient60.readout derive mac sample count prepared observed publicCoordinate jump tameFuel wildFuel := by
  cases found : (TwistReadoutScan60.collect (candidates derive mac sample prepared) observed.small (orders count)).1 with
  | none => simp only [readout, TwistClient60.readout, found]
  | some inputs =>
      simp only [readout, TwistClient60.readout, found, TwistManualCompletion60.finish_reference, finish]

noncomputable def client (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  let count := TwistOrder60.twistCount accelerated template rounds cap tables
  (prepare count).1.bind fun prepared =>
    readout split hash derive mac sample count prepared observed publicCoordinate jump tameFuel wildFuel

theorem client_reference (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    client split hash accelerated template rounds cap tables derive mac sample observed publicCoordinate jump tameFuel wildFuel =
      TwistClient60.client accelerated template rounds cap tables derive mac sample observed publicCoordinate jump tameFuel wildFuel := by
  unfold client TwistClient60.client
  simp only [readout_reference]

theorem variants_agree (leftHash rightHash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    client false leftHash accelerated template rounds cap tables derive mac sample observed publicCoordinate jump tameFuel wildFuel =
      client true rightHash accelerated template rounds cap tables derive mac sample observed publicCoordinate jump tameFuel wildFuel := by
  rw [client_reference, client_reference]

/-- Closed interaction experiment. Only the service-side response receives
the secret; the client and all of its candidate/CRT/log inputs remain public. -/
noncomputable def experiment (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (sample : Ω) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  let count := TwistOrder60.twistCount accelerated template rounds cap tables
  match (prepare count).1 with
  | none => none
  | some prepared => readout split hash derive mac sample count prepared
      (response derive mac sample count prepared secret)
      (ProjectiveIntegerLadder.ladder field 534 4 secret width) jump tameFuel wildFuel

theorem experiment_reference (split : Bool) (hash : TwistCompletion60.CPoint → Nat)
    (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (secret : Nat) (sample : Ω) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    experiment split hash accelerated template rounds cap tables derive mac secret sample jump tameFuel wildFuel =
      TwistClient60.readout derive mac sample referenceCount normal
        (response derive mac sample referenceCount normal secret)
        (ProjectiveIntegerLadder.ladder field 534 4 secret width) jump tameFuel wildFuel := by
  rw [experiment, computed_count, prepare_reference.1]
  exact readout_reference _ _ _ _ _ _ _ _ _ _ _ _

end Cryptopals.TwistManualClient60
