import SEAEtaLevelGuard
import SEASeriesContextValidation
import SEAEtaNewtonLayout

set_option autoImplicit false

/-! Lazy, priced public entry checks in each host's actual order. A check
returns its decision and price together; expensive primality is executed
once. The first failure skips every remaining check. The complete validity
predicate, including manual primality, is derived from those checks. -/
namespace Cryptopals.SEAEtaEntryChecks

open SchoofCrtStepWork SEAEtaNewtonLayout

inductive Failure where
  | level
  | modulus
  | verification
  | route
  deriving DecidableEq

structure Attempt where
  accepted : Bool
  failure : Failure
  work : Nat

abbrev Check := Unit → Attempt

structure Report where
  accepted : Bool
  failure : Option Failure
  checks : Nat
  work : Nat

def run : List Check → Report
  | [] => ⟨true,none,0,1⟩
  | check::rest =>
      let first := check ()
      if first.accepted then
        let later := run rest
        ⟨later.accepted,later.failure,later.checks+1,first.work+2+later.work⟩
      else ⟨false,some first.failure,1,first.work+2⟩

theorem run_accepted_iff (checks : List Check) :
    (run checks).accepted=true ↔ ∀ check∈checks,(check ()).accepted=true := by
  induction checks with
  | nil => simp only [run,List.not_mem_nil,IsEmpty.forall_iff,implies_true]
  | cons check rest ih =>
      by_cases accepted : (check ()).accepted=true
      · simp only [run,accepted,ite_true]
        rw [ih]
        constructor
        · intro all test member
          rcases List.mem_cons.mp member with same | later
          · subst test; exact accepted
          · exact all test later
        · intro all test member
          exact all test (List.mem_cons_of_mem check member)
      · simp only [run,accepted,ite_false,Bool.false_eq_true]
        constructor
        · intro impossible; cases impossible
        · intro all; exact accepted (all check List.mem_cons_self)

theorem failure_none_iff (checks : List Check) :
    (run checks).failure=none ↔ (run checks).accepted=true := by
  induction checks with
  | nil => simp only [run]
  | cons check rest ih =>
      by_cases accepted : (check ()).accepted=true
      · simpa only [run,accepted,ite_true] using ih
      · simp only [run,accepted,ite_false,reduceCtorEq,Bool.false_eq_true]

theorem checks_bound (checks : List Check) : (run checks).checks ≤ checks.length := by
  induction checks with
  | nil => rfl
  | cons check rest ih =>
      rw [run]
      split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem all_checks_count (checks : List Check) (accepted : (run checks).accepted=true) :
    (run checks).checks=checks.length := by
  have all := (run_accepted_iff checks).mp accepted
  induction checks with
  | nil => rfl
  | cons check rest ih =>
      have first := all check List.mem_cons_self
      have tail := (run_accepted_iff rest).mpr (fun t member => all t (List.mem_cons_of_mem check member))
      have later := ih tail (fun t member => all t (List.mem_cons_of_mem check member))
      simp only [run,first,ite_true,List.length_cons,later]

theorem run_cost (checks : List Check) :
    (run checks).work ≤ (checks.map (fun check => (check ()).work+2)).sum+1 := by
  induction checks with
  | nil => rfl
  | cons check rest ih =>
      rw [run]
      split <;> dsimp only <;> simp only [List.map_cons,List.sum_cons] <;> omega

theorem first_failure (checks : List Check) (bad : Failure) (failed : (run checks).failure=some bad) :
    ∃ before current after,checks=before++current::after ∧
      (∀ check∈before,(check ()).accepted=true) ∧ (current ()).accepted=false ∧
      (current ()).failure=bad ∧ (run checks).checks=before.length+1 := by
  induction checks with
  | nil => cases failed
  | cons check rest ih =>
      by_cases accepted : (check ()).accepted=true
      · have tail : (run rest).failure=some bad := by simpa only [run,accepted,ite_true] using failed
        obtain ⟨before,current,after,decomposition,all,rejected,tag,count⟩ := ih tail
        refine ⟨check::before,current,after,?_,?_,rejected,tag,?_⟩
        · simp only [List.cons_append,decomposition]
        · intro test member
          rcases List.mem_cons.mp member with same | previous
          · subst test; exact accepted
          · exact all test previous
        · simp only [run,accepted,ite_true,List.length_cons]
          omega
      · have tag : (check ()).failure=bad := by
          simpa only [run,accepted,Bool.false_eq_true,↓reduceIte,Option.some.injEq] using failed
        have rejected : (check ()).accepted=false := by cases value : (check ()).accepted <;> simp_all
        refine ⟨[],check,rest,rfl,?_,rejected,tag,?_⟩
        · intro test impossible; cases impossible
        · simp only [run,accepted,Bool.false_eq_true,↓reduceIte,List.length_nil,Nat.zero_add]

structure Input where
  level : Int
  modulus : Option Int
  verification : Int
  route : Option Route

def ValidModulus (raw : Option Int) : Prop := ∀ p,raw=some p → 2 ≤ p
def Valid (input : Input) : Prop :=
  (3 ≤ input.level ∧ input.level.toNat.Prime) ∧ 0 ≤ input.verification ∧
    input.route.isSome=true ∧ ValidModulus input.modulus

def levelAttempt (csharp : Bool) (input : Input) : Check := fun _ =>
  let checked := SEAEtaLevelGuard.compute csharp input.level
  ⟨checked.accepted,.level,checked.work⟩
def modulusAttempt (input : Input) : Check := fun _ =>
  ⟨(SEASeriesContextValidation.prepare input.modulus).isSome,.modulus,
    SEASeriesContextValidation.cost input.modulus⟩
def verificationAttempt (input : Input) : Check := fun _ =>
  ⟨decide (0 ≤ input.verification),.verification,charge input.verification 0+3⟩
def routeAttempt (input : Input) : Check := fun _ => ⟨input.route.isSome,.route,32⟩

def checks : Bool → Input → List Check
  | true,input => [levelAttempt true input,modulusAttempt input,verificationAttempt input,routeAttempt input]
  | false,input => [levelAttempt false input,verificationAttempt input,routeAttempt input,modulusAttempt input]

def budget (input : Input) : Nat := SEAEtaLevelGuard.budget input.level+
  SEASeriesContextValidation.cost input.modulus+charge input.verification 0+44

theorem level_accepted (csharp : Bool) (input : Input) :
    ((levelAttempt csharp input) ()).accepted=true ↔ 3 ≤ input.level ∧ input.level.toNat.Prime :=
  SEAEtaLevelGuard.accepted_iff csharp input.level

theorem modulus_accepted (input : Input) :
    ((modulusAttempt input) ()).accepted=true ↔ ValidModulus input.modulus := by
  cases mode : input.modulus with
  | none =>
      simp only [modulusAttempt,mode,SEASeriesContextValidation.prepare,Option.isSome_some]
      constructor
      · intro _ p impossible; cases impossible
      · intro _; trivial
  | some p =>
      by_cases large : 2 ≤ p
      · simp only [modulusAttempt,mode,SEASeriesContextValidation.prepare,large,ite_true,Option.isSome_some]
        constructor
        · intro _ q same
          have equal : p=q := Option.some.inj same
          omega
        · intro _; trivial
      · simp only [modulusAttempt,mode,SEASeriesContextValidation.prepare,large,ite_false,Option.isSome_none,Bool.false_eq_true]
        constructor
        · intro impossible; cases impossible
        · intro valid; exact large (valid p rfl)

theorem verification_accepted (input : Input) :
    ((verificationAttempt input) ()).accepted=true ↔ 0 ≤ input.verification := by
  simp only [verificationAttempt,decide_eq_true_eq]

theorem route_accepted (input : Input) : ((routeAttempt input) ()).accepted=true ↔ input.route.isSome=true := Iff.rfl

theorem validity_iff (csharp : Bool) (input : Input) : (run (checks csharp input)).accepted=true ↔ Valid input := by
  cases csharp <;>
    simp only [run_accepted_iff,checks,List.forall_mem_cons,
      level_accepted,modulus_accepted,verification_accepted,route_accepted,Valid] <;> tauto

theorem complete_cost (csharp : Bool) (input : Input) : (run (checks csharp input)).work ≤ budget input := by
  have bounded := run_cost (checks csharp input)
  have level := SEAEtaLevelGuard.complete_cost csharp input.level
  cases csharp <;>
    simp only [checks,List.map_cons,List.map_nil,List.sum_cons,List.sum_nil,
      levelAttempt,modulusAttempt,verificationAttempt,routeAttempt] at bounded <;>
    dsimp only [budget,checks] <;> omega

theorem complete_check_count (csharp : Bool) (input : Input) : (run (checks csharp input)).checks ≤ 4 := by
  have count := checks_bound (checks csharp input)
  cases csharp <;> simpa only [checks,List.length_cons,List.length_nil] using count

end Cryptopals.SEAEtaEntryChecks
