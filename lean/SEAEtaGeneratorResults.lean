import SEAEtaGeneratorWork

set_option autoImplicit false

/-! Public eta correctness from original signed inputs. A return exists
exactly for valid arguments and unit Newton denominators. Every returned
coefficient is the integral norm coefficient (or its canonical image),
with exact metadata and monic leading row. No runtime-success certificate
or statistical hypothesis is supplied. -/
namespace Cryptopals.SEAEtaGeneratorResults

open SEAEtaEntryChecks SEAEtaEntryData SEAEtaGeneratorWork

def Units (input : Input) : Prop :=
  ∀ p,input.modulus=some p → ∀ j,0 < j → j ≤ input.level.toNat+1 → j.Coprime p.toNat

theorem ready_units (csharp : Bool) (input : Input) (ready : Ready)
    (entered : (SEAEtaEntryData.compute csharp input).ready=some ready) :
    SEAEtaNewtonCoreResults.Admissible ready.context ready.ell ↔ Units input := by
  have fields := returned_fields csharp input ready entered
  constructor
  · intro admissible p mode j positive within
    have mapped : ready.context.modulus=some p.toNat := by rw [fields.2.1,mode]; rfl
    exact admissible p.toNat mapped j positive (by rw [fields.2.2.1]; exact within)
  · intro units p mode j positive within
    cases raw : input.modulus with
    | none =>
        have field := fields.2.1
        rw [raw,Option.map_none] at field
        have impossible : (none : Option Nat)=some p := field.symm.trans mode
        cases impossible
    | some value =>
        have field := fields.2.1
        rw [raw,Option.map_some] at field
        have equal : value.toNat=p := Option.some.inj (field.symm.trans mode)
        have unit := units value raw j positive (by rw [← fields.2.2.1]; exact within)
        simpa only [equal] using unit

theorem ready_returned (csharp : Bool) (input : Input) (valid : Valid input) :
    (SEAEtaEntryData.compute csharp input).ready=some (data csharp input valid) := by
  have accepted := (validity_iff csharp input).mpr valid
  simp only [SEAEtaEntryData.compute,accepted,dite_true]

theorem success (csharp : Bool) (input : Input) (valid : Valid input) (units : Units input) :
    (SEAEtaGeneratorWork.compute csharp input).relation=some (outputView (data csharp input valid)) ∧
      (SEAEtaGeneratorWork.compute csharp input).failure=none := by
  let ready := data csharp input valid
  have entered := ready_returned csharp input valid
  have domain := returned_domain csharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have admissible := (ready_units csharp input ready entered).mpr units
  have body := body_returns ready admissible
  have view := returned_body csharp input ready entered
  exact ⟨view.1.trans body.1,view.2.1.trans body.2⟩

theorem success_iff (csharp : Bool) (input : Input) :
    (SEAEtaGeneratorWork.compute csharp input).relation.isSome=true ↔ Valid input ∧ Units input := by
  constructor
  · intro returned
    cases entered : (SEAEtaEntryData.compute csharp input).ready with
    | none =>
        have failed := (guard_rejected csharp input entered).1
        rw [failed] at returned
        cases returned
    | some ready =>
        have view := returned_body csharp input ready entered
        refine ⟨returned_valid csharp input ready entered,?_⟩
        cases denied : (SEASeriesDenominatorValidation.validate ready.context (ready.ell+1)).failure with
        | some bad =>
            have failed := (body_denominator_rejected ready bad denied).1
            rw [view.1,failed] at returned
            cases returned
        | none =>
            exact (ready_units csharp input ready entered).mp
              ((SEAEtaEntryDomains.denominator_accepted_iff ready.context ready.ell).mp denied)
  · rintro ⟨valid,units⟩
    rw [(success csharp input valid units).1]
    rfl

theorem returned_view (csharp : Bool) (input : Input) (value : Relation)
    (returned : (SEAEtaGeneratorWork.compute csharp input).relation=some value) :
    ∃ valid : Valid input,Units input ∧ value=outputView (data csharp input valid) := by
  have hasValue : (SEAEtaGeneratorWork.compute csharp input).relation.isSome=true := by rw [returned]; rfl
  obtain ⟨valid,units⟩ := (success_iff csharp input).mp hasValue
  have equal : some value=some (outputView (data csharp input valid)) := returned.symm.trans (success csharp input valid units).1
  exact ⟨valid,units,Option.some.inj equal⟩

theorem returned_metadata (csharp : Bool) (input : Input) (value : Relation)
    (returned : (SEAEtaGeneratorWork.compute csharp input).relation=some value) :
    value.ell=input.level.toNat ∧ value.s=SEAEtaParameters.sourceS input.level.toNat ∧
      value.poleOrder=SEAEtaParameters.sourceV input.level.toNat ∧ value.modulus=input.modulus.map Int.toNat ∧
      value.checkedPositiveTerms=input.verification.toNat+1 ∧ value.coefficients.length=input.level.toNat+2 := by
  obtain ⟨valid,units,rfl⟩ := returned_view csharp input value returned
  let ready := data csharp input valid
  have entered := ready_returned csharp input valid
  have domain := returned_domain csharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have admissible := (ready_units csharp input ready entered).mpr units
  have count := SEAEtaNormalizeWork.row_count (SEAEtaNewtonCoreResults.outputs ready.context ready.route ready.ell ready.verification)
  rw [SEAEtaNormalizedBounds.source_length ready.context ready.route ready.ell ready.verification admissible] at count
  exact ⟨rfl,rfl,rfl,rfl,SEAEtaEntryDomains.checked_terms _ _,count⟩

theorem returned_monic (csharp : Bool) (input : Input) (value : Relation)
    (returned : (SEAEtaGeneratorWork.compute csharp input).relation=some value) :
    value.coefficients.getD (input.level.toNat+1) []=[1] := by
  obtain ⟨valid,units,rfl⟩ := returned_view csharp input value returned
  let ready := data csharp input valid
  have entered := ready_returned csharp input valid
  have domain := returned_domain csharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  exact SEAEtaNormalizedCore.leading_row ready.context ready.route ready.ell ready.verification
    ((ready_units csharp input ready entered).mpr units)

def IntegerCorrect (input : Input) (value : Relation) : Prop :=
  ∃ nonzero : input.level.toNat≠0,
    letI : NeZero input.level.toNat := ⟨nonzero⟩
    SEAEtaNormalizedCore.Spec (RingHom.id Int) input.level.toNat input.verification.toNat value.coefficients

def ModularCorrect (input : Input) (value : Relation) (p : Nat) : Prop :=
  ∃ nonzero : input.level.toNat≠0,
    letI : NeZero input.level.toNat := ⟨nonzero⟩
    SEAEtaNormalizedCore.Spec (Int.castRingHom (ZMod p)) input.level.toNat input.verification.toNat value.coefficients

theorem returned_integer (csharp : Bool) (input : Input) (value : Relation)
    (returned : (SEAEtaGeneratorWork.compute csharp input).relation=some value) (mode : input.modulus=none) :
    IntegerCorrect input value := by
  obtain ⟨valid,units,rfl⟩ := returned_view csharp input value returned
  let ready := data csharp input valid
  have entered := ready_returned csharp input valid
  have domain := returned_domain csharp input ready entered
  have nonzero : input.level.toNat≠0 := by have := domain.1; change 3 ≤ input.level.toNat at this; omega
  refine ⟨nonzero,?_⟩
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have integer : ready.context.modulus=none := by change input.modulus.map Int.toNat=none; rw [mode]; rfl
  exact SEAEtaNormalizedCore.integer_spec ready.context ready.route ready.ell ready.verification integer

theorem returned_modular (csharp : Bool) (input : Input) (value : Relation) (p : Int)
    (returned : (SEAEtaGeneratorWork.compute csharp input).relation=some value) (mode : input.modulus=some p) :
    ModularCorrect input value p.toNat := by
  obtain ⟨valid,units,rfl⟩ := returned_view csharp input value returned
  let ready := data csharp input valid
  have entered := ready_returned csharp input valid
  have domain := returned_domain csharp input ready entered
  have nonzero : input.level.toNat≠0 := by have := domain.1; change 3 ≤ input.level.toNat at this; omega
  refine ⟨nonzero,?_⟩
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have modular : ready.context.modulus=some p.toNat := by change input.modulus.map Int.toNat=some p.toNat; rw [mode]; rfl
  have admissible := (ready_units csharp input ready entered).mpr units
  exact SEAEtaNormalizedCore.modular_spec ready.context ready.route ready.ell ready.verification p.toNat modular (admissible _ modular)

theorem returned_canonical (csharp : Bool) (input : Input) (value : Relation) (p : Int)
    (returned : (SEAEtaGeneratorWork.compute csharp input).relation=some value) (mode : input.modulus=some p)
    (x : Nat) (within : x ≤ input.level.toNat+1) :
    SEAEtaNewtonCanonical.Canonical p.toNat (value.coefficients.getD x []) := by
  obtain ⟨valid,units,rfl⟩ := returned_view csharp input value returned
  let ready := data csharp input valid
  have entered := ready_returned csharp input valid
  have domain := returned_domain csharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have modular : ready.context.modulus=some p.toNat := by change input.modulus.map Int.toNat=some p.toNat; rw [mode]; rfl
  have admissible := (ready_units csharp input ready entered).mpr units
  exact SEAEtaNormalizedCore.canonical ready.context ready.route ready.ell ready.verification p.toNat x modular (admissible _ modular) within

theorem failure_none_iff_returned (csharp : Bool) (input : Input) :
    (SEAEtaGeneratorWork.compute csharp input).failure=none ↔
      (SEAEtaGeneratorWork.compute csharp input).relation.isSome=true := by
  cases entered : (SEAEtaEntryData.compute csharp input).ready with
  | none =>
      have view := guard_rejected csharp input entered
      cases failed : (SEAEtaEntryData.compute csharp input).failure with
      | none =>
          have impossible := (SEAEtaEntryData.failure_none_iff csharp input).mp failed
          rw [entered] at impossible
          cases impossible
      | some tag =>
          rw [view.1,view.2.1,failed,Option.map_some]
          simp only [reduceCtorEq,Option.isSome_none,Bool.false_eq_true]
  | some ready =>
      have domain := returned_domain csharp input ready entered
      have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
      have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
      have view := returned_body csharp input ready entered
      cases denied : (SEASeriesDenominatorValidation.validate ready.context (ready.ell+1)).failure with
      | some bad =>
          have body := body_denominator_rejected ready bad denied
          rw [view.1,body.1,view.2.1,body.2.1]
          simp only [reduceCtorEq,Option.isSome_none,Bool.false_eq_true]
      | none =>
          have body := body_returns ready ((SEAEtaEntryDomains.denominator_accepted_iff _ _).mp denied)
          rw [view.1,body.1,view.2.1,body.2]
          simp only [Option.isSome_some]

theorem output_host_agreement (input : Input) (valid : Valid input) (units : Units input) :
    outputView (data true input valid)=outputView (data false input valid) := by
  let left := data true input valid
  let right := data false input valid
  have entered := ready_returned true input valid
  have domain := returned_domain true input left entered
  have nonzero : input.level.toNat≠0 := by have := domain.1; change 3 ≤ input.level.toNat at this; omega
  have : NeZero input.level.toNat := ⟨nonzero⟩
  have : Fact (Nat.Prime input.level.toNat) := ⟨valid.1.2⟩
  have admissible := (ready_units true input left entered).mpr units
  have sameMode : right.context.modulus=left.context.modulus := rfl
  have raw : SEAEtaNewtonCoreResults.outputs left.context left.route input.level.toNat input.verification.toNat=
      SEAEtaNewtonCoreResults.outputs right.context right.route input.level.toNat input.verification.toNat := by
    cases mode : left.context.modulus with
    | none =>
        exact SEAEtaNewtonCoreResults.integer_host_order_agreement left.context right.context left.route right.route
          input.level.toNat input.verification.toNat mode (sameMode.trans mode)
    | some p =>
        exact SEAEtaNewtonCoreResults.modular_host_order_agreement left.context right.context left.route right.route
          input.level.toNat input.verification.toNat p mode (sameMode.trans mode) (admissible p mode)
  have normalized := congrArg (fun rows => (SEAEtaNormalizeWork.compute rows).rows) raw
  exact congrArg (fun rows => makeRelation left rows) normalized

theorem successful_host_agreement (input : Input) (valid : Valid input) (units : Units input) :
    (SEAEtaGeneratorWork.compute true input).relation=(SEAEtaGeneratorWork.compute false input).relation := by
  rw [(success true input valid units).1,(success false input valid units).1]
  exact congrArg some (output_host_agreement input valid units)

theorem complete_host_agreement (input : Input) :
    (SEAEtaGeneratorWork.compute true input).relation=(SEAEtaGeneratorWork.compute false input).relation := by
  cases left : (SEAEtaGeneratorWork.compute true input).relation with
  | none =>
      cases right : (SEAEtaGeneratorWork.compute false input).relation with
      | none => rfl
      | some value =>
          have success : (SEAEtaGeneratorWork.compute false input).relation.isSome=true := by rw [right]; rfl
          obtain ⟨valid,units⟩ := (success_iff false input).mp success
          have equal := successful_host_agreement input valid units
          rw [left,right] at equal
          cases equal
  | some value =>
      have success : (SEAEtaGeneratorWork.compute true input).relation.isSome=true := by rw [left]; rfl
      obtain ⟨valid,units⟩ := (success_iff true input).mp success
      exact left.symm.trans (successful_host_agreement input valid units)

end Cryptopals.SEAEtaGeneratorResults
