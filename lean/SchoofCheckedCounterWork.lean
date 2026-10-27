import SchoofCounterBoundaryWork
import SchoofCurveGuardWork

set_option autoImplicit false

/-! Once-only signed input validation composed with the generated classical
counter. The geometric instance is derived from the actual discriminant
test. A field-predicate body remains an explicit external fee: the theorem
is deterministic on its stated prime-field domain. -/
namespace Cryptopals.SchoofCheckedCounterWork

open SchoofCounterSelectedWork SchoofCounterBoundaryWork

variable {p height : Nat} [Fact (Nat.Prime p)]

structure Input (p height : Nat) where
  csharp : Bool
  elementary : Bool
  oddOnly : Bool
  a : Int
  b : Int
  within : p<2^height
  aBound : a.natAbs.size≤height
  bBound : b.natAbs.size≤height

def configuration (input : Input p height) (accepted : SchoofCurveGuardWork.accepts p input.a input.b=true) :
    Configuration p height :=
  ⟨⟨input.csharp,input.a,input.b,(by have := (SchoofCurveGuardWork.accepted_conditions p input.a input.b accepted).1; omega),
    input.within,input.aBound,input.bBound⟩,input.elementary,input.oddOnly⟩

theorem configuration_elliptic (input : Input p height)
    (accepted : SchoofCurveGuardWork.accepts p input.a input.b=true) :
    (QuadraticTwistCount.shortCurve ((configuration input accepted).curve.a : ZMod p)
      ((configuration input accepted).curve.b : ZMod p)).IsElliptic :=
  SchoofCurveGuardWork.accepted_isElliptic p input.a input.b accepted

def guardWork (input : Input p height) (fieldPredicateWork : Nat) : Nat :=
  SchoofCurveGuardWork.cost p input.a input.b+(if p<5 then 0 else fieldPredicateWork)

omit [Fact (Nat.Prime p)] in
theorem guard_cost (input : Input p height) (fieldPredicateWork : Nat) :
    guardWork input fieldPredicateWork≤SchoofCurveGuardWork.budget height height+fieldPredicateWork := by
  have paid := SchoofCurveGuardWork.cost_bound p height height input.within input.a input.b input.aBound input.bBound
  unfold guardWork
  split <;> omega

noncomputable def checked (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat) : Report :=
  if accepted : SchoofCurveGuardWork.accepts p input.a input.b=true then
    let := configuration_elliptic input accepted
    let report := count (configuration input accepted) inputs prime
    { report with work := guardWork input fieldPredicateWork+report.work+1 }
  else ⟨none,guardWork input fieldPredicateWork+1,0,0,[],[],[]⟩

noncomputable def budget (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat) : Nat :=
  SchoofCurveGuardWork.budget height height+fieldPredicateWork+1+
    if accepted : SchoofCurveGuardWork.accepts p input.a input.b=true then
      let := configuration_elliptic input accepted
      SchoofCounterBoundaryWork.budget (configuration input accepted) inputs prime
    else 0

theorem complete_cost (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat) :
    (checked input inputs prime fieldPredicateWork).work+(checked input inputs prime fieldPredicateWork).retained≤
      budget input inputs prime fieldPredicateWork := by
  have guard := guard_cost input fieldPredicateWork
  by_cases accepted : SchoofCurveGuardWork.accepts p input.a input.b=true
  · let := configuration_elliptic input accepted
    have paid := SchoofCounterBoundaryWork.complete_cost (configuration input accepted) inputs prime
    simp only [checked,budget,accepted,↓reduceDIte]
    omega
  · simp only [checked,budget,accepted,Bool.false_eq_true,↓reduceDIte,Nat.add_zero]
    omega

theorem rejected (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat)
    (invalid : SchoofCurveGuardWork.accepts p input.a input.b≠true) :
    checked input inputs prime fieldPredicateWork=
      ⟨none,guardWork input fieldPredicateWork+1,0,0,[],[],[]⟩ := by
  simp only [checked,invalid,Bool.false_eq_true,↓reduceDIte]

theorem accepted_report (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat)
    (accepted : SchoofCurveGuardWork.accepts p input.a input.b=true) :
    let := configuration_elliptic input accepted
    let report := count (configuration input accepted) inputs prime
    checked input inputs prime fieldPredicateWork=
      { report with work := guardWork input fieldPredicateWork+report.work+1 } := by
  simp only [checked,accepted,↓reduceDIte]

theorem actual_order (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat)
    (accepted : SchoofCurveGuardWork.accepts p input.a input.b=true) (distinct : inputs.Nodup)
    (wide : 2*(SchoofCounterRootPolicyWork.begin (policy (configuration input accepted)) p).bound<
      (inputs.filter (fun q => q≠p)).prod) :
    (checked input inputs prime fieldPredicateWork).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) := by
  let := configuration_elliptic input accepted
  rw [accepted_report input inputs prime fieldPredicateWork accepted]
  exact SchoofCounterBoundaryWork.actual_order (configuration input accepted) inputs prime distinct wide

theorem external_cost (input : Input p height) (inputs : List Nat)
    (prime : ∀ q∈inputs, Nat.Prime q) (fieldPredicateWork : Nat) (enabled : Bool)
    (prefixPreparationWork : Nat) (nextPrimeWork : Nat→Nat) (callbackWork : SchoofSourceCRT.Residue→Nat) :
    let report := checked input inputs prime fieldPredicateWork
    report.work+report.retained+
      externalWork input.oddOnly enabled prefixPreparationWork nextPrimeWork callbackWork report≤
      budget input inputs prime fieldPredicateWork+
        externalWork input.oddOnly enabled prefixPreparationWork nextPrimeWork callbackWork report :=
  Nat.add_le_add_right (complete_cost input inputs prime fieldPredicateWork) _

end Cryptopals.SchoofCheckedCounterWork
