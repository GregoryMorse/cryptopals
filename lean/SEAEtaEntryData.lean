import SEAEtaEntryChecks

set_option autoImplicit false

/-! Checked entry data is constructed directly from the successful lazy
validator. Its erased proof fields derive context validity and primality;
there is no second prime scan or caller-supplied acceptance certificate. -/
namespace Cryptopals.SEAEtaEntryData

open SEAEtaEntryChecks SEASeriesReductionWork SEAEtaNewtonLayout

def inputContext (csharp : Bool) (input : Input) (valid : Valid input) : Context :=
  ⟨csharp,input.modulus.map Int.toNat,by
    intro p returned
    cases mode : input.modulus with
    | none => simp only [mode,Option.map_none] at returned; cases returned
    | some raw =>
        have large := valid.2.2.2 raw mode
        have cast := Int.toNat_of_nonneg (show 0 ≤ raw by omega)
        simp only [mode,Option.map_some,Option.some.injEq] at returned
        omega⟩

structure Ready where
  context : Context
  ell : Nat
  verification : Nat
  route : Route

def data (csharp : Bool) (input : Input) (valid : Valid input) : Ready :=
  ⟨inputContext csharp input valid,input.level.toNat,input.verification.toNat,input.route.getD .series⟩

structure Report where
  ready : Option Ready
  failure : Option Failure
  checks : Nat
  work : Nat

def compute (csharp : Bool) (input : Input) : Report :=
  let checked := run (checks csharp input)
  if accepted : checked.accepted=true then
    ⟨some (data csharp input ((validity_iff csharp input).mp accepted)),none,checked.checks,checked.work+10⟩
  else ⟨none,checked.failure,checked.checks,checked.work+2⟩

def budget (input : Input) : Nat := SEAEtaEntryChecks.budget input+10

theorem returned_valid (csharp : Bool) (input : Input) (ready : Ready)
    (returned : (compute csharp input).ready=some ready) : Valid input := by
  dsimp only [compute] at returned
  split at returned
  next accepted => exact (validity_iff csharp input).mp accepted
  next _ => cases returned

theorem returned_fields (csharp : Bool) (input : Input) (ready : Ready)
    (returned : (compute csharp input).ready=some ready) :
    ready.context.csharp=csharp ∧ ready.context.modulus=input.modulus.map Int.toNat ∧
      ready.ell=input.level.toNat ∧ ready.verification=input.verification.toNat ∧
      input.route=some ready.route := by
  dsimp only [compute] at returned
  split at returned
  next accepted =>
    have same := Option.some.inj returned
    subst ready
    refine ⟨rfl,rfl,rfl,rfl,?_⟩
    have valid := (validity_iff csharp input).mp accepted
    change input.route=some (input.route.getD .series)
    cases mode : input.route with
    | none =>
        have impossible := valid.2.2.1
        rw [mode] at impossible
        cases impossible
    | some route => rfl
  next _ => cases returned

theorem returned_domain (csharp : Bool) (input : Input) (ready : Ready)
    (returned : (compute csharp input).ready=some ready) :
    3 ≤ ready.ell ∧ ready.ell.Prime ∧ (ready.ell : Int)=input.level ∧
      (ready.verification : Int)=input.verification := by
  have valid := returned_valid csharp input ready returned
  have fields := returned_fields csharp input ready returned
  have three : 3 ≤ input.level := valid.1.1
  have levelCast := Int.toNat_of_nonneg (show 0 ≤ input.level by have := valid.1.1; omega)
  have verificationCast := Int.toNat_of_nonneg valid.2.1
  rw [fields.2.2.1,fields.2.2.2.1]
  exact ⟨by omega,valid.1.2,levelCast,verificationCast⟩

theorem returned_iff (csharp : Bool) (input : Input) :
    (compute csharp input).ready.isSome=true ↔ Valid input := by
  by_cases accepted : (run (checks csharp input)).accepted=true
  · simp only [compute,accepted,dite_true,Option.isSome_some]
    constructor
    · intro _; exact (validity_iff csharp input).mp accepted
    · intro _; trivial
  · simp only [compute,accepted,dite_false,Option.isSome_none,Bool.false_eq_true]
    constructor
    · intro impossible; cases impossible
    · intro valid; exact accepted ((validity_iff csharp input).mpr valid)

theorem failure_exact (csharp : Bool) (input : Input) :
    (compute csharp input).failure=(run (checks csharp input)).failure := by
  by_cases accepted : (run (checks csharp input)).accepted=true
  · simp only [compute,accepted,dite_true]
    exact ((SEAEtaEntryChecks.failure_none_iff _).mpr accepted).symm
  · simp only [compute,accepted,Bool.false_eq_true,dite_false]

theorem failure_none_iff (csharp : Bool) (input : Input) :
    (compute csharp input).failure=none ↔ (compute csharp input).ready.isSome=true := by
  rw [failure_exact,SEAEtaEntryChecks.failure_none_iff]
  exact (validity_iff csharp input).trans (returned_iff csharp input).symm

theorem complete_cost (csharp : Bool) (input : Input) : (compute csharp input).work ≤ budget input := by
  have bounded := SEAEtaEntryChecks.complete_cost csharp input
  dsimp only [compute,budget]
  split <;> dsimp only <;> omega

theorem complete_check_count (csharp : Bool) (input : Input) : (compute csharp input).checks ≤ 4 := by
  have count := SEAEtaEntryChecks.complete_check_count csharp input
  dsimp only [compute]
  split <;> exact count

end Cryptopals.SEAEtaEntryData
