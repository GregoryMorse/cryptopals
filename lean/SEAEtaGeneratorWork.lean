import SEAEtaEntryDomains
import SEAEtaNormalizedCore

set_option autoImplicit false

/-! The complete guarded eta entry. Each expensive phase is computed once:
lazy entry validation, eager denominator validation, the actual cached core,
then normalized returned rows. Every rejected exit retains all paid work.
The budget depends on original checked parameters, never output heights. -/
namespace Cryptopals.SEAEtaGeneratorWork

open SchoofCrtStepWork SEASeriesReductionWork SEAEtaEntryChecks SEAEtaEntryData

structure Relation where
  ell : Nat
  s : Nat
  poleOrder : Nat
  coefficients : List (List Int)
  modulus : Option Nat
  checkedPositiveTerms : Nat

inductive Failure where
  | guard (tag : SEAEtaEntryChecks.Failure)
  | denominator (divisor : Nat)
  | core (phase : SEAEtaNewtonCoreWork.Phase) (site : Nat×Nat)

structure Report where
  relation : Option Relation
  failure : Option Failure
  work : Nat

def makeRelation (ready : Ready) (rows : List (List Int)) : Relation :=
  ⟨ready.ell,SEAEtaParameters.sourceS ready.ell,SEAEtaParameters.sourceV ready.ell,rows,ready.context.modulus,
    SEAEtaParameterBounds.precision ready.ell ready.verification-SEAEtaParameters.sourceV ready.ell-1⟩

def metadataWork (ready : Ready) : Nat :=
  let p := SEAEtaParameterBounds.precision ready.ell ready.verification
  let v := SEAEtaParameters.sourceV ready.ell
  charge p v+charge (p-v : Nat) 1+16

def body (ready : Ready) : Report :=
  let validated := SEASeriesDenominatorValidation.validate ready.context (ready.ell+1)
  match validated.failure with
  | some bad => ⟨none,some (.denominator bad),validated.work+2⟩
  | none =>
      let recovered := SEAEtaNewtonCoreWork.compute ready.context ready.route ready.ell ready.verification
      match recovered.rows with
      | none => ⟨none,recovered.failure.map (fun bad => .core bad.1 bad.2),validated.work+recovered.work+3⟩
      | some rows =>
          let emitted := SEAEtaNormalizeWork.compute rows
          ⟨some (makeRelation ready emitted.rows),none,
            validated.work+recovered.work+emitted.work+metadataWork ready+6⟩

def bodyBudget (ready : Ready) : Nat :=
  SEASeriesDenominatorValidation.budget ready.context (ready.ell+1) (ready.ell+1).size+
    SEAEtaNewtonCoreWork.budget ready.context ready.route ready.ell ready.verification+
    SEAEtaNormalizedBounds.budget ready.context ready.ell ready.verification+metadataWork ready+6

def compute (csharp : Bool) (input : Input) : Report :=
  let checked := SEAEtaEntryData.compute csharp input
  match checked.ready with
  | none => ⟨none,checked.failure.map Failure.guard,checked.work+2⟩
  | some ready =>
      let made := body ready
      ⟨made.relation,made.failure,checked.work+made.work+2⟩

def budget (csharp : Bool) (input : Input) : Nat :=
  SEAEtaEntryData.budget input+
    (match (SEAEtaEntryData.compute csharp input).ready with
     | none => 0
     | some ready => bodyBudget ready)+2

def outputView (ready : Ready) : Relation :=
  makeRelation ready (SEAEtaNormalizedCore.normalized ready.context ready.route ready.ell ready.verification)

theorem body_denominator_rejected (ready : Ready) (bad : Nat)
    (failed : (SEASeriesDenominatorValidation.validate ready.context (ready.ell+1)).failure=some bad) :
    (body ready).relation=none ∧ (body ready).failure=some (.denominator bad) ∧
      (body ready).work=(SEASeriesDenominatorValidation.validate ready.context (ready.ell+1)).work+2 := by
  simp only [body,failed,and_self]

theorem body_returns (ready : Ready) [NeZero ready.ell] [Fact (Nat.Prime ready.ell)]
    (admissible : SEAEtaNewtonCoreResults.Admissible ready.context ready.ell) :
    (body ready).relation=some (outputView ready) ∧ (body ready).failure=none := by
  have validated := (SEAEtaEntryDomains.denominator_accepted_iff ready.context ready.ell).mpr admissible
  have returned := SEAEtaNewtonCoreResults.core_returns ready.context ready.route ready.ell ready.verification admissible
  rw [body,validated]
  dsimp only
  rw [returned.1]
  exact ⟨rfl,rfl⟩

theorem body_complete_cost (ready : Ready) [NeZero ready.ell] [Fact (Nat.Prime ready.ell)] :
    (body ready).work ≤ bodyBudget ready := by
  have validated := SEAEtaEntryDomains.denominator_complete_cost ready.context ready.ell
  cases failed : (SEASeriesDenominatorValidation.validate ready.context (ready.ell+1)).failure with
  | some bad =>
      rw [body,failed]
      dsimp only [bodyBudget]
      omega
  | none =>
      have admissible := (SEAEtaEntryDomains.denominator_accepted_iff ready.context ready.ell).mp failed
      have returned := SEAEtaNewtonCoreResults.core_returns ready.context ready.route ready.ell ready.verification admissible
      have recovered := SEAEtaNewtonCoreWork.complete_cost ready.context ready.route ready.ell ready.verification (NeZero.pos ready.ell)
      have emitted := SEAEtaNormalizedBounds.complete_normalization_cost ready.context ready.route ready.ell ready.verification admissible
      rw [body,failed]
      dsimp only
      rw [returned.1]
      dsimp only [bodyBudget]
      omega

theorem guard_rejected (csharp : Bool) (input : Input)
    (failed : (SEAEtaEntryData.compute csharp input).ready=none) :
    (compute csharp input).relation=none ∧
      (compute csharp input).failure=(SEAEtaEntryData.compute csharp input).failure.map Failure.guard ∧
      (compute csharp input).work=(SEAEtaEntryData.compute csharp input).work+2 := by
  simp only [compute,failed,and_self]

theorem returned_body (csharp : Bool) (input : Input) (ready : Ready)
    (entered : (SEAEtaEntryData.compute csharp input).ready=some ready) :
    (compute csharp input).relation=(body ready).relation ∧ (compute csharp input).failure=(body ready).failure ∧
      (compute csharp input).work=(SEAEtaEntryData.compute csharp input).work+(body ready).work+2 := by
  simp only [compute,entered,and_self]

theorem complete_cost (csharp : Bool) (input : Input) : (compute csharp input).work ≤ budget csharp input := by
  have guarded := SEAEtaEntryData.complete_cost csharp input
  cases entered : (SEAEtaEntryData.compute csharp input).ready with
  | none =>
      simp only [compute,budget,entered,Nat.add_zero]
      omega
  | some ready =>
      have domain := SEAEtaEntryData.returned_domain csharp input ready entered
      have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
      have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
      have priced := body_complete_cost ready
      simp only [compute,budget,entered]
      omega

theorem metadata_exact (ready : Ready) (rows : List (List Int)) :
    (makeRelation ready rows).ell=ready.ell ∧ (makeRelation ready rows).s=SEAEtaParameters.sourceS ready.ell ∧
      (makeRelation ready rows).poleOrder=SEAEtaParameters.sourceV ready.ell ∧
      (makeRelation ready rows).coefficients=rows ∧ (makeRelation ready rows).modulus=ready.context.modulus ∧
      (makeRelation ready rows).checkedPositiveTerms=ready.verification+1 := by
  simp only [makeRelation,SEAEtaEntryDomains.checked_terms,and_self]

end Cryptopals.SEAEtaGeneratorWork
