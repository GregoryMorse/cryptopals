/-! Prepared, unchecked complete-call accounting. The first raw-result
refinement currently exceeds the compiler budget; see the retained
MD4CompleteWork55 source/log/memory failures. Do not register as checked. -/
import MD4SearchWork55
import MD4HostComplete55

set_option autoImplicit false
set_option Elab.async false

/-! Complete source-shaped call accounting. Prices are in explicitly
chosen API units, not elementary CPU instructions. In particular the
preparation weight prices the whole correction pipeline; this module
does not assume or prove the paper's three-hash average for that pipeline. -/
namespace Cryptopals.MD4CompleteWork55


open MD4SourceByteBridge55

-- Keep imported execution circuits abstract during algebraic refinement.
-- Explicit source equalities, rather than reduction, connect these calls.
attribute [local irreducible] Option.map MD4SearchWork55.select MD4HostProgram55.program
  MD4NaitoSearch55.selectCandidate MD4HostSelector55.hostSelection
  MD4HostComplete55.independentCheck

abbrev Bytes := MD4HostComplete55.Bytes
abbrev Result := Nat × Bytes

structure Prices where
  preparation : Nat
  indexedConstruction : Nat
  tailTest : Nat
  incrementalEdit : Nat
  verification : Nat

structure Report where
  result : Option Result
  work : Nat

def rawFrom (prices : Prices) (source : Option MD4HostProgram55.Block) : Report :=
  match source with
  | none => ⟨none, prices.preparation⟩
  | some prepared =>
      let selected := MD4SearchWork55.select prepared
      ⟨selected.result.map (fun result => (result.1, encode result.2)),
        prices.preparation + prices.indexedConstruction * selected.trials +
          prices.tailTest * (1 + selected.trials) + prices.incrementalEdit * selected.edits⟩

private theorem raw_from_result (prices : Prices) (source : Option MD4HostProgram55.Block) :
    (rawFrom prices source).result =
      (source.bind MD4HostSelector55.hostSelection).map (fun result => (result.1, encode result.2)) := by
  cases source with
  | none => simp only [rawFrom, Option.bind_none, Option.map_none]
  | some value =>
      have same : (MD4SearchWork55.select value).result = MD4HostSelector55.hostSelection value :=
        (MD4SearchWork55.select_result value).trans
          (MD4HostSelector55.host_selection_eq_model value).symm
      have encoded := congrArg (fun selected : Option (Nat × MD4HostProgram55.Block) =>
        selected.map (fun result => (result.1, encode result.2))) same
      dsimp only [rawFrom, Option.bind_some]
      exact encoded


def raw (prices : Prices) (input : Bytes) : Report :=
  rawFrom prices (MD4HostProgram55.program (decode input))


theorem raw_result (prices : Prices) (input : Bytes) :
    (raw prices input).result = MD4HostComplete55.rawBytes input :=
  raw_from_result prices (MD4HostProgram55.program (decode input))


def verify (prices : Prices) (report : Report) : Report :=
  match report.result with
  | none => report
  | some result =>
      ⟨if MD4HostComplete55.independentCheck result.2 then some result else none,
        report.work + prices.verification⟩

private theorem verify_result (prices : Prices) (report : Report) :
    (verify prices report).result = report.result.bind
      (fun result => if MD4HostComplete55.independentCheck result.2 then some result else none) := by
  unfold verify
  cases returned : report.result
  · exact returned
  · rfl

def attempt (prices : Prices) (input : Bytes) : Report := verify prices (raw prices input)


theorem attempt_result (prices : Prices) (input : Bytes) :
    (attempt prices input).result = MD4HostComplete55.verifiedBytes input := by
  change (verify prices (raw prices input)).result = _
  rw [verify_result, raw_result]
  rfl


def attemptCap (prices : Prices) : Nat :=
  prices.preparation + prices.indexedConstruction * (2 ^ 19 - 1) +
    prices.tailTest * 2 ^ 19 + prices.incrementalEdit * (19 * (2 ^ 19 - 1)) + prices.verification

private theorem raw_from_work (prices : Prices) (source : Option MD4HostProgram55.Block) :
    (rawFrom prices source).work + prices.verification ≤ attemptCap prices := by
  unfold rawFrom
  cases source with
  | none =>
      unfold attemptCap
      omega
  | some value =>
      have trials := MD4SearchWork55.select_trials value
      have tests := MD4SearchWork55.complete_tail_test_cap value
      have edits := (MD4SearchWork55.select_edits value).trans (Nat.mul_le_mul_left 19 trials)
      have construction := Nat.mul_le_mul_left prices.indexedConstruction trials
      have tail := Nat.mul_le_mul_left prices.tailTest tests
      have changes := Nat.mul_le_mul_left prices.incrementalEdit edits
      exact Nat.add_le_add_right
        (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add_left construction prices.preparation) tail) changes)
        prices.verification

theorem raw_work (prices : Prices) (input : Bytes) :
    (raw prices input).work + prices.verification ≤ attemptCap prices :=
  raw_from_work prices (MD4HostProgram55.program (decode input))

private theorem verify_work (prices : Prices) (report : Report) :
    (verify prices report).work ≤ report.work + prices.verification := by
  unfold verify
  cases returned : report.result with
  | none => exact Nat.le_add_right _ _
  | some result => exact le_refl _

theorem attempt_work (prices : Prices) (input : Bytes) :
    (attempt prices input).work ≤ attemptCap prices :=
  (verify_work prices (raw prices input)).trans (raw_work prices input)


def scan (prices : Prices) : List Bytes → Nat → Report
  | [], _ => ⟨none, 0⟩
  | input :: rest, ordinal =>
      let current := attempt prices input
      match current.result with
      | some result => ⟨some (ordinal, result.2), current.work⟩
      | none =>
          let later := scan prices rest (ordinal + 1)
          ⟨later.result, current.work + later.work⟩

theorem scan_result (prices : Prices) (inputs : List Bytes) (ordinal : Nat) :
    (scan prices inputs ordinal).result =
      MD4HostRetry55.countedSearchWith MD4HostComplete55.verifiedBytes inputs ordinal := by
  induction inputs generalizing ordinal with
  | nil => rfl
  | cons input rest ih =>
      simp only [scan, MD4HostRetry55.countedSearchWith, ← attempt_result prices input]
      cases returned : (attempt prices input).result with
      | none => exact ih _
      | some result => rfl

theorem scan_work (prices : Prices) (inputs : List Bytes) (ordinal : Nat) :
    (scan prices inputs ordinal).work ≤ inputs.length * attemptCap prices := by
  induction inputs generalizing ordinal with
  | nil => simp [scan]
  | cons input rest ih =>
      have current := attempt_work prices input
      have later := ih (ordinal + 1)
      simp only [scan]
      cases returned : (attempt prices input).result with
      | none =>
          simpa only [List.length_cons, Nat.add_mul, Nat.one_mul, Nat.add_comm] using
            Nat.add_le_add current later
      | some result =>
          simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
          exact current.trans (Nat.le_add_left _ _)

def complete (prices : Prices) (inputs : List Bytes) : Report :=
  let prefix := scan prices inputs 1
  match prefix.result with
  | some _ => prefix
  | none =>
      let fallback := attempt prices MD4HostRetry55.zeroBytes
      ⟨fallback.result.map (fun result => (inputs.length + 1, result.2)),
        prefix.work + fallback.work⟩

theorem complete_result (prices : Prices) (inputs : List Bytes) :
    (complete prices inputs).result = MD4HostComplete55.complete inputs := by
  unfold complete MD4HostComplete55.complete
  rw [← scan_result prices inputs 1]
  cases returned : (scan prices inputs 1).result with
  | none => simp only [attempt_result]
  | some result => rfl

theorem complete_work (prices : Prices) (inputs : List Bytes) :
    (complete prices inputs).work ≤ (inputs.length + 1) * attemptCap prices := by
  have prefix := scan_work prices inputs 1
  have fallback := attempt_work prices MD4HostRetry55.zeroBytes
  unfold complete
  cases returned : (scan prices inputs 1).result with
  | none => simpa only [Nat.add_mul, Nat.one_mul] using Nat.add_le_add prefix fallback
  | some result =>
      simp only [Nat.add_mul, Nat.one_mul]
      exact prefix.trans (Nat.le_add_right _ _)

theorem complete_correct (prices : Prices) (inputs : List Bytes) :
    ∃ ordinal candidate, (complete prices inputs).result = some (ordinal, candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ inputs.length + 1 ∧
      candidate.toList ≠ (partnerBytes candidate).toList ∧
      MD4.digest candidate.toList = MD4.digest (partnerBytes candidate).toList := by
  rw [complete_result]
  exact MD4HostComplete55.complete_counted_collision inputs

end Cryptopals.MD4CompleteWork55
