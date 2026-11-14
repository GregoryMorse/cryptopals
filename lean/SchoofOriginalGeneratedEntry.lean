import SchoofClassicalAdmissionWork
import SchoofCheckedCounterWork
import SchoofCounterGeneratedCore
import CurveCounterEntryDomains

set_option autoImplicit false
set_option Elab.async false

/-! Original classical admission and generated complete core. The only
host selector premise is an original field-bit representability domain;
the actual manual predicate is executed and priced, including aborts. -/
namespace Cryptopals.SchoofOriginalGeneratedEntry

open SchoofCheckedCounterWork (Input configuration configuration_elliptic)

variable {p height : Nat} [Fact (Nat.Prime p)]

def Supported (input : Input p height) : Prop := input.csharp=true → p.size≤33550335

omit [Fact (Nat.Prime p)] in
theorem selector_room (input : Input p height) (supported : Supported input) :
    input.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p≤2147483647 :=
  fun host => (CurveCounterEntryDomains.selector_and_root_fit p (supported host)).1

structure Report where
  entry : SchoofClassicalAdmissionWork.Report
  core : Option SchoofCounterBoundaryWork.Report
  result : Option Int
  work : Nat
  retained : Nat

noncomputable def compute (input : Input p height) (supported : Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) : Report :=
  let entry := SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables
  if accepted : entry.accepted=true then
    let valid := SchoofClassicalAdmissionWork.accepted_curve input.csharp p input.a input.b rounds cap tables accepted
    let := configuration_elliptic input valid
    let core := SchoofCounterGeneratedCore.count (configuration input valid) (selector_room input supported)
    ⟨entry,some core,core.result,entry.work+core.work+3,core.retained⟩
  else ⟨entry,none,none,entry.work+1,0⟩

noncomputable def budget (input : Input p height) (supported : Supported input) (rounds cap : Nat) : Nat :=
  SchoofClassicalAdmissionWork.budget height p rounds cap+
    if valid : SchoofCurveGuardWork.accepts p input.a input.b=true then
      let := configuration_elliptic input valid
      SchoofCounterGeneratedCore.budget (configuration input valid) (selector_room input supported)+3
    else 1

attribute [local irreducible] SchoofClassicalAdmissionWork.compute SchoofClassicalAdmissionWork.budget
  SchoofCounterGeneratedCore.count SchoofCounterGeneratedCore.budget

theorem entry_exact (input : Input p height) (supported : Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) :
    (compute input supported rounds cap tables).entry=
      SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables := by
  unfold compute
  dsimp only
  split <;> rfl

theorem rejected_no_core (input : Input p height) (supported : Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (rejected : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables).accepted=false) :
    (compute input supported rounds cap tables).core=none ∧
      (compute input supported rounds cap tables).result=none ∧
      (compute input supported rounds cap tables).retained=0 ∧
      (compute input supported rounds cap tables).work=
        (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables).work+1 := by
  simp only [compute,rejected,Bool.false_eq_true,↓reduceDIte,and_self]

theorem sampling_no_core (input : Input p height) (supported : Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (large : 5≤p)
    (aborted : (SEAEntryPrimalityWork.compute input.csharp p rounds cap tables).value=none) :
    (compute input supported rounds cap tables).core=none ∧ (compute input supported rounds cap tables).result=none := by
  have rejected := (SchoofClassicalAdmissionWork.sampling_rejected input.csharp p input.a input.b rounds cap tables large aborted).1
  exact ⟨(rejected_no_core input supported rounds cap tables rejected).1,
    (rejected_no_core input supported rounds cap tables rejected).2.1⟩

theorem complete_cost (input : Input p height) (supported : Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3)) :
    (compute input supported rounds cap tables).work+(compute input supported rounds cap tables).retained≤
      budget input supported rounds cap := by
  have entry := SchoofClassicalAdmissionWork.complete_cost input.csharp p height input.a input.b rounds cap tables
    input.within input.aBound input.bBound wordWidth
  unfold compute
  dsimp only
  split
  · rename_i accepted
    let valid := SchoofClassicalAdmissionWork.accepted_curve input.csharp p input.a input.b rounds cap tables accepted
    let := configuration_elliptic input valid
    have core := SchoofCounterGeneratedCore.complete_cost (configuration input valid) (selector_room input supported)
    simp only [budget,valid,↓reduceDIte]
    omega
  · dsimp only
    unfold budget
    split <;> (try dsimp only) <;> omega

theorem accepted_order (input : Input p height) (supported : Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables).accepted=true) :
    (compute input supported rounds cap tables).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) := by
  let valid := SchoofClassicalAdmissionWork.accepted_curve input.csharp p input.a input.b rounds cap tables accepted
  let := configuration_elliptic input valid
  simpa only [compute,accepted,↓reduceDIte,configuration] using
    SchoofCounterGeneratedCore.actual_order (configuration input valid) (selector_room input supported)

end Cryptopals.SchoofOriginalGeneratedEntry
