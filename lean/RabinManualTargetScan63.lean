import RabinSource63

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped linear membership for manual Rabin target scans. -/
namespace Cryptopals.RabinManualTargetScan63

open GF128WordPolynomial GF128WordDivision RabinSource63 RabinCached63
abbrev Word := GF128Bit.Word

def scanTargets (step : Nat) : List Nat -> Bool × Nat
  | [] => (false, 0)
  | target :: rest =>
      if target = step then (true, 1)
      else
        let later := scanTargets step rest
        (later.1, later.2 + 1)

theorem scan_targets_result (step : Nat) (targets : List Nat) :
    (scanTargets step targets).1 = true <-> step ∈ targets := by
  induction targets with
  | nil =>
      constructor
      · intro impossible
        cases impossible
      · intro impossible
        cases impossible
  | cons target rest ih =>
      by_cases same : target = step
      · subst target
        constructor
        · intro _
          exact List.mem_cons_self
        · intro _
          simp [scanTargets]
      · have scanEq : scanTargets step (target :: rest) =
            ((scanTargets step rest).1, (scanTargets step rest).2 + 1) := by
          simp [scanTargets, same]
        rw [scanEq]
        change (scanTargets step rest).1 = true <-> step ∈ (target :: rest)
        rw [ih]
        constructor
        · exact List.mem_cons_of_mem target
        · intro member
          rcases List.mem_cons.mp member with head | tail
          · exact False.elim (same head.symm)
          · exact tail

theorem scan_targets_decide (step : Nat) (targets : List Nat)
    [Decidable (step ∈ targets)] :
    (scanTargets step targets).1 = decide (step ∈ targets) := by
  by_cases member : step ∈ targets
  · have found := (scan_targets_result step targets).mpr member
    simp [member, found]
  · have absent : (scanTargets step targets).1 = false := by
      cases found : (scanTargets step targets).1 with
      | false => rfl
      | true => exact False.elim (member ((scan_targets_result step targets).mp found))
    simp [member, absent]

theorem scan_targets_work_le (step : Nat) (targets : List Nat) :
    (scanTargets step targets).2 <= targets.length := by
  induction targets with
  | nil => rfl
  | cons target rest ih =>
      by_cases same : target = step
      · simp [scanTargets, same]
      · simp only [scanTargets, same, ↓reduceIte, List.length_cons]
        omega

def runManual {modulus : List Word}
    {nonempty : trimWords modulus = [] -> False} :
    Nat -> RabinCached63.State modulus nonempty -> List Nat -> Bool
  | 0, state, _ => decide (state.cached = (RabinCached63.initial modulus nonempty).cached)
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      if (scanTargets next.index targets).1 = true ∧
          RabinCached63.witness next ≠ [1] then false
      else runManual rounds next targets

theorem manual_run_eq {modulus : List Word}
    {nonempty : trimWords modulus = [] -> False}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) :
    runManual rounds state targets = RabinSource63.run rounds state targets := by
  classical
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
      have scan := scan_targets_decide (RabinCached63.step state).index targets
      simp only [runManual, RabinSource63.run, ih]
      rw [scan]
      simp only [decide_eq_true_eq]

def runScanWork {modulus : List Word}
    {nonempty : trimWords modulus = [] -> False} :
    Nat -> RabinCached63.State modulus nonempty -> List Nat -> Nat
  | 0, _, _ => 0
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      let scanned := scanTargets next.index targets
      if scanned.1 = true ∧ RabinCached63.witness next ≠ [1] then
        scanned.2
      else scanned.2 + runScanWork rounds next targets

def runManualWithWork {modulus : List Word}
    {nonempty : trimWords modulus = [] -> False}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) : Bool × Nat :=
  (runManual rounds state targets, runScanWork rounds state targets)

theorem manual_with_work_result {modulus : List Word}
    {nonempty : trimWords modulus = [] -> False}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) :
    (runManualWithWork rounds state targets).1 =
      RabinSource63.run rounds state targets := by
  simp only [runManualWithWork, manual_run_eq]

theorem manual_with_work_le (rounds : Nat) {modulus : List Word}
    {nonempty : trimWords modulus = [] -> False}
    (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) :
    (runManualWithWork rounds state targets).2 <=
      rounds * targets.length := by
  change runScanWork rounds state targets <= rounds * targets.length
  induction rounds generalizing state with
  | zero => simp [runScanWork]
  | succ rounds ih =>
      have scan := scan_targets_work_le (RabinCached63.step state).index targets
      have tail := ih (RabinCached63.step state)
      have span : (rounds + 1) * targets.length =
          rounds * targets.length + targets.length := by ring
      rw [runScanWork, span]
      split <;> omega

theorem manual_scan_le_counted_rounds (rounds : Nat)
    {modulus : List Word} {nonempty : trimWords modulus = [] -> False}
    (state : RabinCached63.State modulus nonempty) (targets : List Nat) :
    runScanWork rounds state targets <=
      (RabinSource63.counted rounds state targets).rounds * targets.length := by
  classical
  induction rounds generalizing state with
  | zero => simp [runScanWork, RabinSource63.counted]
  | succ rounds ih =>
      have scanBound := scan_targets_work_le (RabinCached63.step state).index targets
      have scanEq := scan_targets_decide (RabinCached63.step state).index targets
      rw [runScanWork, RabinSource63.counted]
      rw [scanEq]
      simp only [decide_eq_true_eq]
      split
      · dsimp only [RabinSource63.Counted.rounds]
        simpa only [one_mul] using scanBound
      · have tail := ih (RabinCached63.step state)
        dsimp only [RabinSource63.Counted.rounds]
        nlinarith

end Cryptopals.RabinManualTargetScan63
