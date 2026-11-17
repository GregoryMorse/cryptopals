import TwistCombined60
import TwistCompletion60
import TwistParityTags60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistClient60
open TwistParameters60 TwistPlan60 TwistComputedEntry60

structure Observations (Tag : Type) where
  small : Nat → Tag
  combined : Tag
  parity : Tag

variable {Ω Key Tag : Type} [DecidableEq Tag]

def candidates (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (prepared : Prepared) (order scalar : Nat) : Tag :=
  mac sample order (derive sample order
    (ProjectiveIntegerLadder.ladder field 534 (lookup prepared order) scalar width))

/-- Honest mathematical service: private scalar operations on the submitted
coordinates, with separate query domains for the small factors, combined
order and u=1 parity observation. No correct residue or parity bit is supplied. -/
def response (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (secret : Nat) : Observations Tag :=
  ⟨(fun order => candidates derive mac sample prepared order secret),
    TwistCombined60.tags derive mac sample count prepared secret,
    TwistParityTags60.response (fun value input => derive value 1 input)
      (fun value key => mac value 1 key) secret sample⟩

noncomputable def proposal (stride : Nat) (jump : TwistCompletion60.CPoint → Nat)
    (tameFuel wildFuel : Nat) (point : TwistCompletion60.CPoint) (residue : Nat) : Option Nat :=
  (CompleteIntervalWalk.trial
    (Multiplicative.ofAdd (stride • ConcreteCanonicalResidueCompletion.base))
    (Multiplicative.ofAdd (point - residue • ConcreteCanonicalResidueCompletion.base))
    (fun value => jump value.toAdd) 0
    (BoundedResidueCompletion.upper baseOrder stride residue) tameFuel wildFuel).1

noncomputable def finish (stride publicCoordinate : Nat) (residues : List Nat)
    (parity : Option Nat) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  parity.bind fun bit =>
    (CompleteSignParity.finishPublic field (-95051) 11279326
      ConcreteCanonicalResidueCompletion.base baseOrder stride (TwistCompletion60.publicInput publicCoordinate)
      residues (proposal stride jump tameFuel wildFuel) bit).1

theorem finish_reference (publicCoordinate : Nat) (residues : List Nat)
    (parity : Option Nat) (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    finish (modulus referenceCount) publicCoordinate residues parity jump tameFuel wildFuel =
      TwistCompletion60.finish publicCoordinate residues parity jump tameFuel wildFuel := by
  rw [reference_modulus]
  rfl

noncomputable def readout (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (count : Nat) (prepared : Prepared) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  match (TwistReadoutScan60.collect (candidates derive mac sample prepared) observed.small (orders count)).1 with
  | none => none
  | some inputs =>
      let values := SignedCrtRepresentatives.rawRepresentatives inputs
      let retained := TwistCombined60.filter derive mac sample count prepared observed.combined values
      let parity := TwistParityTags60.classify (fun value input => derive value 1 input)
        (fun value key => mac value 1 key) sample observed.parity
      finish (modulus count) publicCoordinate retained parity jump tameFuel wildFuel

/-- Count once, cache all eight point searches once, then consume only
observations and the public key. The secret is absent from this program. -/
noncomputable def client (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  let count := TwistOrder60.twistCount accelerated template rounds cap tables
  (prepare count).1.bind fun prepared =>
    readout derive mac sample count prepared observed publicCoordinate jump tameFuel wildFuel

omit [DecidableEq Tag] in
theorem candidates_reference (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (order : Nat) (member : order ∈ orders referenceCount) :
    candidates derive mac sample normal order = TwistObserved60.tags derive mac sample order := by
  funext scalar
  unfold candidates
  rw [lookup_normal order member]
  rfl

theorem collection_congr (queries : List Nat) (left right : Nat → Nat → Tag)
    (leftObserved rightObserved : Nat → Tag)
    (same : ∀ order ∈ queries, left order = right order ∧ leftObserved order = rightObserved order) :
    TwistReadoutScan60.collect left leftObserved queries = TwistReadoutScan60.collect right rightObserved queries := by
  induction queries with
  | nil => rfl
  | cons order rest ih =>
      have first := same order (by simp)
      have later := ih (fun query member => same query (by simp [member]))
      simp only [TwistReadoutScan60.collect, first.1, first.2, later]

theorem reference_period : (orders referenceCount).foldl Nat.lcm 1 = modulus referenceCount := by
  rw [reference_orders, reference_modulus]
  decide +kernel

theorem reference_residues (secret : Nat) :
    secret % modulus referenceCount ∈ SignedCrtRepresentatives.rawRepresentatives
      (TwistReadoutScan60.unsignedRecords secret (orders referenceCount)) ∧
    ∀ value ∈ SignedCrtRepresentatives.rawRepresentatives
      (TwistReadoutScan60.unsignedRecords secret (orders referenceCount)), value < modulus referenceCount := by
  have positive := fun order member => (selected_primes order member).pos
  constructor
  · rw [← reference_period]
    exact TwistReadoutScan60.raw_representatives_complete secret _ (by rw [reference_orders]; decide) positive
  · intro value member
    have bound := SignedCrtRepresentatives.raw_bounded _ value
      (TwistReadoutScan60.records_positive secret _ positive) member
    rw [TwistReadoutScan60.records_period, reference_period] at bound
    exact bound

theorem readout_recovers (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (secret : Nat) (within : secret < baseOrder)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat)
    (separated : ∀ order ∈ orders referenceCount, ∀ guess < TwistReadoutScan60.halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      TwistObserved60.tags derive mac sample order guess ≠ TwistObserved60.response derive mac secret sample order)
    (parityDistinct : TwistParityTags60.tags (fun value input => derive value 1 input)
      (fun value key => mac value 1 key) sample 0 ≠
        TwistParityTags60.tags (fun value input => derive value 1 input) (fun value key => mac value 1 key) sample 1) :
    readout derive mac sample referenceCount normal (response derive mac sample referenceCount normal secret)
      (ProjectiveIntegerLadder.ladder field 534 4 secret width) jump tameFuel wildFuel = some secret := by
  have collection := collection_congr (orders referenceCount)
    (candidates derive mac sample normal) (TwistObserved60.tags derive mac sample)
    (response derive mac sample referenceCount normal secret).small (TwistObserved60.response derive mac secret sample)
    (fun order member => ⟨candidates_reference derive mac sample order member,
      congrFun (candidates_reference derive mac sample order member) secret⟩)
  have found := TwistObserved60.collection_recovers derive mac secret sample within separated
  have scanned : (TwistReadoutScan60.collect (candidates derive mac sample normal)
      (response derive mac sample referenceCount normal secret).small (orders referenceCount)).1 =
        some (TwistReadoutScan60.unsignedRecords secret (orders referenceCount)) := by rw [collection]; exact found
  have parity := TwistParityTags60.classified (fun value input => derive value 1 input)
    (fun value key => mac value 1 key) secret sample (within.trans scalar_room) parityDistinct
  unfold readout
  simp only [scanned]
  rw [finish_reference]
  change TwistCompletion60.finish _ (TwistCombined60.filter derive mac sample referenceCount normal
    (TwistCombined60.tags derive mac sample referenceCount normal secret) _) _ jump tameFuel wildFuel = _
  simp only [response]
  rw [parity]
  apply TwistCompletion60.complete_recovery secret within
  · intro value member
    have original := ((TwistCombined60.filter_mem derive mac sample referenceCount normal _ _ value).mp member).1
    change value < 37220200115549684379403037
    rw [← reference_modulus]
    exact (reference_residues secret).2 value original
  · change secret % 37220200115549684379403037 ∈ _
    rw [← reference_modulus]
    exact TwistCombined60.true_retained derive mac sample secret within _ (reference_residues secret).1

theorem computed_count (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    TwistOrder60.twistCount accelerated template rounds cap tables = referenceCount :=
  (TwistOrder60.computed_published_counts accelerated template rounds cap tables).2

theorem client_reference (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (derive : Ω → Nat → Nat → Key) (mac : Ω → Nat → Key → Tag)
    (sample : Ω) (observed : Observations Tag) (publicCoordinate : Nat)
    (jump : TwistCompletion60.CPoint → Nat) (tameFuel wildFuel : Nat) :
    client accelerated template rounds cap tables derive mac sample observed publicCoordinate jump tameFuel wildFuel =
      readout derive mac sample referenceCount normal observed publicCoordinate jump tameFuel wildFuel := by
  rw [client, computed_count, prepare_reference.1]
  rfl

end Cryptopals.TwistClient60
