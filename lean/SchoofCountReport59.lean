import SchoofAutomaticSource

set_option autoImplicit false

namespace Cryptopals.SchoofCountReport59

open QuadraticTwistCount SchoofGeneralFrobenius SchoofPreparedHost
open SchoofPrimeResidue SchoofGeneralSource SchoofAuxiliaryPrefix

structure Receipt where
  ell : Nat
  value : Nat
  attempts : Nat
  tests : Nat

def Receipt.toResidue (receipt : Receipt) : SchoofSourceCRT.Residue :=
  ⟨receipt.ell, receipt.value⟩

def attemptLimit (ell : Nat) : Nat := 4 * ((ell ^ 2 - 1) / 2) - 1

def testLimit (p ell : Nat) : Nat :=
  attemptLimit ell * (8 * Nat.size (p % ell) + 10 * ell)

def Verified (p : Nat) (actual : Int) (receipt : Receipt) : Prop :=
  Nat.Prime receipt.ell ∧ 2 < receipt.ell ∧ receipt.ell ≠ p ∧
    receipt.value = (actual % (receipt.ell : Int)).toNat ∧
    receipt.attempts ≤ attemptLimit receipt.ell ∧
    receipt.tests ≤ testLimit p receipt.ell

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

/-- Retain the counters from the same answer-free source scan that supplies
    each residue. No reported residue or target order is an input. -/
noncomputable def collectReports (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) : List (Auxiliary p) → Option (List Receipt)
  | [] => some []
  | step :: rest => do
      let (value, attempts, tests) ← residue (K := K) backend p a b largeField step
      let tail ← collectReports backend p a b largeField rest
      some (⟨step.ell, value, attempts, tests⟩ :: tail)

theorem collect_reports_correct (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (steps : List (Auxiliary p)) :
    ∃ receipts, collectReports (K := K) backend p a b largeField steps = some receipts ∧
      collect (K := K) backend p a b largeField steps =
        some (receipts.map Receipt.toResidue) ∧
      receipts.map Receipt.ell = steps.map Auxiliary.ell ∧
      ∀ receipt ∈ receipts, Verified p (actualTrace p a b) receipt := by
  induction steps with
  | nil => exact ⟨[], rfl, rfl, rfl, by simp⟩
  | cons step rest ih =>
      obtain ⟨attempts, tests, returned, attemptBound, testBound⟩ :=
        residue_correct (K := K) backend p a b largeField step
      obtain ⟨tail, tailReturned, erased, indices, good⟩ := ih
      let head : Receipt :=
        ⟨step.ell, (actualTrace p a b % (step.ell : Int)).toNat, attempts, tests⟩
      have distinct : step.ell ≠ p := by
        intro same
        have zero := step.primeToField
        change (step.ell : ZMod p) ≠ 0 at zero
        simp [same] at zero
      refine ⟨head :: tail, ?_, ?_, ?_, ?_⟩
      · simp [collectReports, returned, tailReturned, head]
      · simp [collect, returned, erased, head, Receipt.toResidue]
      · simp only [List.map_cons, indices, head]
      · intro receipt member
        rcases List.mem_cons.mp member with same | member
        · subst receipt
          exact ⟨step.prime, by dsimp [head, Auxiliary.ell]; have := step.positive; omega,
            distinct, rfl, attemptBound, testBound⟩
        · exact good receipt member

theorem sum_bounds (p : Nat) (actual : Int) (receipts : List Receipt)
    (good : ∀ receipt ∈ receipts, Verified p actual receipt) :
    (receipts.map Receipt.attempts).sum ≤
        (receipts.map (fun receipt => attemptLimit receipt.ell)).sum ∧
    (receipts.map Receipt.tests).sum ≤
        (receipts.map (fun receipt => testLimit p receipt.ell)).sum := by
  induction receipts with
  | nil => simp
  | cons head tail ih =>
      have headGood := good head (by simp)
      have tailGood := ih (fun receipt member => good receipt (by simp [member]))
      simp only [List.map_cons, List.sum_cons]
      exact ⟨Nat.add_le_add headGood.2.2.2.2.1 tailGood.1,
        Nat.add_le_add headGood.2.2.2.2.2 tailGood.2⟩

noncomputable def countReport (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) : Option (Int × List Receipt) := do
  let steps ← auxiliaryPrefix p
  let receipts ← collectReports (K := K) backend p a b largeField steps
  let trace ← SchoofSourceCRT.recover (receipts.map Receipt.toResidue)
    (2 * p.sqrt + 2) (2 * p.sqrt + 1)
  some ((p : Int) + 1 - trace, receipts)

theorem count_report_correct (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) :
    ∃ receipts, countReport (K := K) backend p a b largeField =
        some ((Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int), receipts) ∧
      receipts.length ≤ Nat.size (2 * (2 * p.sqrt + 2)) ∧
      (∀ receipt ∈ receipts, Verified p (actualTrace p a b) receipt) ∧
      (receipts.map Receipt.attempts).sum ≤
        (receipts.map (fun receipt => attemptLimit receipt.ell)).sum ∧
      (receipts.map Receipt.tests).sum ≤
        (receipts.map (fun receipt => testLimit p receipt.ell)).sum := by
  obtain ⟨steps, selected, coprime, wide, length⟩ := prefix_correct p
  obtain ⟨receipts, returned, erased, indices, good⟩ :=
    collect_reports_correct (K := K) backend p a b largeField steps
  have recovered := recover_order_correct (K := K) backend p a b largeField
    steps coprime wide
  cases traceReturned : SchoofSourceCRT.recover (receipts.map Receipt.toResidue)
      (2 * p.sqrt + 2) (2 * p.sqrt + 1) with
  | none => simp [recoverOrder, erased, traceReturned] at recovered
  | some trace =>
      have orderEq : (p : Int) + 1 - trace =
          (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
        simpa [recoverOrder, erased, traceReturned] using recovered
      have sameLength := congrArg List.length indices
      simp only [List.length_map] at sameLength
      exact ⟨receipts, by simp [countReport, selected, returned, traceReturned, orderEq],
        by omega, good, sum_bounds p (actualTrace p a b) receipts good⟩

/-- Neither a wrong answer nor exhausted mathematical search is possible.
    This concerns the finite source model, not an OS wall-clock/RAM limit. -/
theorem count_report_no_failure (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) :
    countReport (K := K) backend p a b largeField ≠ none ∧
      ∀ order receipts,
        countReport (K := K) backend p a b largeField = some (order, receipts) →
          order = (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  obtain ⟨receipts, returned, _⟩ := count_report_correct (K := K)
    backend p a b largeField
  constructor
  · rw [returned]
    exact Option.some_ne_none _
  · intro order other found
    have same := Option.some.inj (found.symm.trans returned)
    exact congrArg Prod.fst same

theorem returned_report_indices (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (order : Int) (receipts : List Receipt)
    (found : countReport (K := K) backend p a b largeField = some (order, receipts)) :
    ∃ steps, auxiliaryPrefix p = some steps ∧
      receipts.map Receipt.ell = steps.map Auxiliary.ell := by
  obtain ⟨steps, selected, _, _, _⟩ := prefix_correct p
  obtain ⟨actual, returned, _, indices, _⟩ :=
    collect_reports_correct (K := K) backend p a b largeField steps
  cases traceReturned : SchoofSourceCRT.recover (actual.map Receipt.toResidue)
      (2 * p.sqrt + 2) (2 * p.sqrt + 1) with
  | none => simp [countReport, selected, returned, traceReturned] at found
  | some trace =>
      have same : actual = receipts := by
        have pairEq : ((p : Int) + 1 - trace, actual) = (order, receipts) := by
          simpa [countReport, selected, returned, traceReturned] using found
        exact congrArg Prod.snd pairEq
      exact ⟨steps, selected, same ▸ indices⟩

end Cryptopals.SchoofCountReport59
