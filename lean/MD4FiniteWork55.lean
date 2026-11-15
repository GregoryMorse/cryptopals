import Std

set_option autoImplicit false
set_option Elab.async false

/-! Structural accounting for a prepared, verified, bounded search. All
callbacks stay abstract here. A concrete adapter must prove callback
equivalence and instantiate the trial/edit bounds; prices name their units. -/
namespace Cryptopals.MD4FiniteWork55

variable {Input Block Bytes : Type}

structure Prices where
  preparation : Nat
  indexedConstruction : Nat
  tailTest : Nat
  incrementalEdit : Nat
  verification : Nat

structure Selection (Block : Type) where
  result : Option (Nat × Block)
  trials : Nat
  edits : Nat

structure Report (Bytes : Type) where
  result : Option (Nat × Bytes)
  work : Nat

def rawFrom (select : Block → Selection Block) (encode : Block → Bytes)
    (prices : Prices) (prepared : Option Block) : Report Bytes :=
  match prepared with
  | none => ⟨none, prices.preparation⟩
  | some block =>
      let chosen := select block
      ⟨chosen.result.map (fun result => (result.1, encode result.2)),
        prices.preparation + prices.indexedConstruction * chosen.trials +
          prices.tailTest * (1 + chosen.trials) + prices.incrementalEdit * chosen.edits⟩

theorem raw_from_result (select : Block → Selection Block)
    (model : Block → Option (Nat × Block)) (encode : Block → Bytes)
    (same : ∀ block, (select block).result = model block)
    (prices : Prices) (prepared : Option Block) :
    (rawFrom select encode prices prepared).result =
      (prepared.bind model).map (fun result => (result.1, encode result.2)) := by
  cases prepared with
  | none => rfl
  | some block =>
      simp only [rawFrom, Option.bind_some, same]

def rawFields (result : Block → Option (Nat × Block)) (trials edits : Block → Nat)
    (encode : Block → Bytes) (prices : Prices) (prepared : Option Block) : Report Bytes :=
  rawFrom (fun block => ⟨result block, trials block, edits block⟩) encode prices prepared

theorem raw_fields_result (result model : Block → Option (Nat × Block))
    (trials edits : Block → Nat) (encode : Block → Bytes)
    (same : ∀ block, result block = model block) (prices : Prices) (prepared : Option Block) :
    (rawFields result trials edits encode prices prepared).result =
      (prepared.bind model).map (fun found => (found.1, encode found.2)) :=
  raw_from_result (fun block => ⟨result block, trials block, edits block⟩) model encode same prices prepared

def attemptCap (prices : Prices) (trials editsPerTrial : Nat) : Nat :=
  prices.preparation + prices.indexedConstruction * trials +
    prices.tailTest * (1 + trials) + prices.incrementalEdit * (editsPerTrial * trials) +
      prices.verification

theorem raw_from_work (select : Block → Selection Block) (encode : Block → Bytes)
    (prices : Prices) (trials editsPerTrial : Nat)
    (trialBound : ∀ block, (select block).trials ≤ trials)
    (editBound : ∀ block, (select block).edits ≤ editsPerTrial * (select block).trials)
    (prepared : Option Block) :
    (rawFrom select encode prices prepared).work + prices.verification ≤
      attemptCap prices trials editsPerTrial := by
  cases prepared with
  | none => simp only [rawFrom, attemptCap]; omega
  | some block =>
      have construction := Nat.mul_le_mul_left prices.indexedConstruction (trialBound block)
      have tail := Nat.mul_le_mul_left prices.tailTest (Nat.add_le_add_left (trialBound block) 1)
      have edits := Nat.mul_le_mul_left prices.incrementalEdit
        (Nat.le_trans (editBound block) (Nat.mul_le_mul_left editsPerTrial (trialBound block)))
      exact Nat.add_le_add_right
        (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add_left construction prices.preparation) tail) edits)
        prices.verification

theorem raw_fields_work (result : Block → Option (Nat × Block))
    (trials edits : Block → Nat) (encode : Block → Bytes) (prices : Prices)
    (trialCap editsPerTrial : Nat) (trialBound : ∀ block, trials block ≤ trialCap)
    (editBound : ∀ block, edits block ≤ editsPerTrial * trials block) (prepared : Option Block) :
    (rawFields result trials edits encode prices prepared).work + prices.verification ≤
      attemptCap prices trialCap editsPerTrial :=
  raw_from_work (fun block => ⟨result block, trials block, edits block⟩) encode prices
    trialCap editsPerTrial trialBound editBound prepared

def verify (check : Bytes → Bool) (prices : Prices) (report : Report Bytes) : Report Bytes :=
  match report.result with
  | none => report
  | some result =>
      ⟨if check result.2 then some result else none, report.work + prices.verification⟩

theorem verify_result (check : Bytes → Bool) (prices : Prices) (report : Report Bytes) :
    (verify check prices report).result =
      report.result.bind (fun result => if check result.2 then some result else none) := by
  unfold verify
  cases returned : report.result
  · exact returned
  · rfl

theorem verify_work (check : Bytes → Bool) (prices : Prices) (report : Report Bytes) :
    (verify check prices report).work ≤ report.work + prices.verification := by
  unfold verify
  cases report.result with
  | none => exact Nat.le_add_right _ _
  | some result => exact Nat.le_refl _

theorem verify_rejection_charged (check : Bytes → Bool) (prices : Prices)
    (report : Report Bytes) (result : Nat × Bytes)
    (returned : report.result = some result) (rejected : check result.2 = false) :
    (verify check prices report).result = none ∧
      (verify check prices report).work = report.work + prices.verification := by
  simp only [verify, returned, rejected, Bool.false_eq_true, ↓reduceIte, and_self]

def counted (select : Input → Option (Nat × Bytes)) :
    List Input → Nat → Option (Nat × Bytes)
  | [], _ => none
  | input :: rest, ordinal =>
      match select input with
      | some result => some (ordinal, result.2)
      | none => counted select rest (ordinal + 1)

def scan (attempt : Input → Report Bytes) : List Input → Nat → Report Bytes
  | [], _ => ⟨none, 0⟩
  | input :: rest, ordinal =>
      let current := attempt input
      match current.result with
      | some result => ⟨some (ordinal, result.2), current.work⟩
      | none =>
          let later := scan attempt rest (ordinal + 1)
          ⟨later.result, current.work + later.work⟩

theorem scan_result (attempt : Input → Report Bytes) (select : Input → Option (Nat × Bytes))
    (same : ∀ input, (attempt input).result = select input) (inputs : List Input) (ordinal : Nat) :
    (scan attempt inputs ordinal).result = counted select inputs ordinal := by
  induction inputs generalizing ordinal with
  | nil => rfl
  | cons input rest ih =>
      simp only [scan, counted, ← same input]
      cases returned : (attempt input).result with
      | none => exact ih _
      | some result => rfl

theorem scan_work (attempt : Input → Report Bytes) (cap : Nat)
    (bounded : ∀ input, (attempt input).work ≤ cap) (inputs : List Input) (ordinal : Nat) :
    (scan attempt inputs ordinal).work ≤ inputs.length * cap := by
  induction inputs generalizing ordinal with
  | nil => simp [scan]
  | cons input rest ih =>
      have current := bounded input
      have later := ih (ordinal + 1)
      simp only [scan]
      cases returned : (attempt input).result with
      | none =>
          simpa only [List.length_cons, Nat.add_mul, Nat.one_mul, Nat.add_comm] using
            Nat.add_le_add current later
      | some result =>
          simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
          exact Nat.le_trans current (Nat.le_add_left _ _)

theorem scan_failure_work (attempt : Input → Report Bytes) (inputs : List Input) (ordinal : Nat)
    (failed : (scan attempt inputs ordinal).result = none) :
    (scan attempt inputs ordinal).work = (inputs.map (fun input => (attempt input).work)).sum := by
  induction inputs generalizing ordinal with
  | nil => rfl
  | cons input rest ih =>
      simp only [scan] at failed ⊢
      cases returned : (attempt input).result with
      | some result => simp only [returned] at failed; contradiction
      | none =>
          simp only [returned] at failed ⊢
          simp only [List.map_cons, List.sum_cons]
          rw [ih _ failed]

def completed (select : Input → Option (Nat × Bytes)) (fallback : Input)
    (inputs : List Input) : Option (Nat × Bytes) :=
  match counted select inputs 1 with
  | some result => some result
  | none => (select fallback).map (fun result => (inputs.length + 1, result.2))

def complete (attempt : Input → Report Bytes) (fallback : Input) (inputs : List Input) : Report Bytes :=
  let earlier := scan attempt inputs 1
  match earlier.result with
  | some _ => earlier
  | none =>
      let last := attempt fallback
      ⟨last.result.map (fun result => (inputs.length + 1, result.2)), earlier.work + last.work⟩

theorem complete_result (attempt : Input → Report Bytes)
    (select : Input → Option (Nat × Bytes)) (same : ∀ input, (attempt input).result = select input)
    (fallback : Input) (inputs : List Input) :
    (complete attempt fallback inputs).result = completed select fallback inputs := by
  unfold complete completed
  rw [← scan_result attempt select same inputs 1]
  cases returned : (scan attempt inputs 1).result with
  | none => simp only [returned, same]
  | some result => simp only [returned]

theorem complete_work (attempt : Input → Report Bytes) (cap : Nat)
    (bounded : ∀ input, (attempt input).work ≤ cap) (fallback : Input) (inputs : List Input) :
    (complete attempt fallback inputs).work ≤ (inputs.length + 1) * cap := by
  have earlier := scan_work attempt cap bounded inputs 1
  have last := bounded fallback
  unfold complete
  cases returned : (scan attempt inputs 1).result with
  | none => simpa only [returned, Nat.add_mul, Nat.one_mul] using Nat.add_le_add earlier last
  | some result =>
      simp only [returned, Nat.add_mul, Nat.one_mul]
      exact Nat.le_trans earlier (Nat.le_add_right _ _)

theorem complete_fallback_work (attempt : Input → Report Bytes) (fallback : Input)
    (inputs : List Input) (failed : (scan attempt inputs 1).result = none) :
    (complete attempt fallback inputs).work =
      (inputs.map (fun input => (attempt input).work)).sum + (attempt fallback).work := by
  simp only [complete, failed, scan_failure_work attempt inputs 1 failed]

end Cryptopals.MD4FiniteWork55
