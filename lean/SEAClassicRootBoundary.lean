import SEAClassicBranchFrames
import SEANativeRootCounterWork
import SEAModularRootCorrespondence

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The actual classic root-call boundary: checked counter preparation,
original-input root argument height, explicit error versus nonsquare, and
the canonical returned root needed by the two-sign scalar stage. -/
namespace Cryptopals.SEAClassicRootBoundary

open SEAStateResult SEAHeightProgram SEAClassicBranchFrames

def argumentRegister (q : Parameters) : Nat := SEAClassicBranchLayout.rootRegister q.csharp-1
def argumentBits (q : Parameters) : Nat := branchHeights q false (argumentRegister q)

def counter (q : Parameters) : Action Nat Unit := fun state =>
  let done := SEANativeRootCounterWork.prepare q.csharp q.p
  ⟨done.value,state,done.work⟩

theorem counter_bounded (q : Parameters) [Fact (Nat.Prime q.p)] :
    Bounded (fun count => count=q.p.size) (fun _ => True) (SEANativeRootCounterWork.budget q.p) (counter q) := by
  refine ⟨fun _ _ => SEANativeRootCounterWork.complete_cost q.csharp q.p (SEAModularRootPowerWork.modulus_bits q.p),?_⟩
  intro state good
  refine ⟨True.intro,?_⟩
  intro count returned
  exact ((SEANativeRootCounterWork.returned_iff q.csharp q.p count).mp returned).2

def RootBounded (p : Nat) (root : Option Int) : Prop :=
  ∀ value, root=some value → 0 ≤ value ∧ value < p

def root (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment) (limit : Nat) : Action (Option Int) Unit :=
  fun state =>
    let done := SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))
    ⟨match done.value with
      | .error _ => none
      | .ok none => some none
      | .ok (some value) => some (some (value : Int)),state,done.work+2⟩

def rootBudget (q : Parameters) : Nat :=
  SEAModularRootEntryWork.budget q.csharp q.p q.p.size (argumentBits q)+2

theorem root_some_iff (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment) (limit : Nat)
    (state : Unit) (value : Int) :
    (root q ready limit state).value=some (some value) ↔
      ∃ natural, (SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))).value=.ok (some natural) ∧
        (natural : Int)=value := by
  unfold root
  dsimp only
  cases returned : (SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))).value with
  | error error => simp
  | ok result => cases result <;> simp

theorem root_none_iff (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment) (limit : Nat) (state : Unit) :
    (root q ready limit state).value=some none ↔
      (SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))).value=.ok none := by
  unfold root
  dsimp only
  cases returned : (SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))).value with
  | error error => simp
  | ok result => cases result <;> simp

theorem root_error_iff (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment) (limit : Nat) (state : Unit) :
    (root q ready limit state).value=none ↔
      (SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))).value=.error () := by
  unfold root
  dsimp only
  cases returned : (SEAModularRootEntryWork.compute q.csharp q.p limit (ready (argumentRegister q))).value with
  | error error => cases error; simp
  | ok result => cases result <;> simp

theorem root_bounded (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment)
    (valid : Within (branchHeights q false) ready) (limit : Nat) (exactLimit : limit=q.p.size) :
    Bounded (RootBounded q.p) (fun _ => True) (rootBudget q) (root q ready limit) := by
  subst limit
  have cost := SEAModularRootEntryWork.complete_cost q.csharp q.p q.p.size (argumentBits q)
    (ready (argumentRegister q)) (Nat.le_refl _) (valid (argumentRegister q))
  constructor
  · intro state good
    change (SEAModularRootEntryWork.compute q.csharp q.p q.p.size (ready (argumentRegister q))).work+2 ≤ _
    unfold rootBudget
    omega
  · intro state good
    refine ⟨True.intro,?_⟩
    intro result returned value chosen
    have combined : (root q ready q.p.size state).value=some (some value) := by rw [returned,chosen]
    obtain ⟨natural,native,same⟩ := (root_some_iff q ready q.p.size state value).mp combined
    have range := (SEAModularRootCorrespondence.returned_root_sound q.csharp q.p q.p.size
      (ready (argumentRegister q)) natural native).2
    rw [← same]
    exact ⟨by omega,by exact_mod_cast range⟩

theorem returned_root_bits (q : Parameters) (root : Option Int) (bounded : RootBounded q.p root)
    (value : Int) (returned : root=some value) : value.natAbs.size ≤ q.p.size :=
  SchoofCrtStepWork.canonical_bits value q.p q.p.size (bounded value returned) (Nat.le_refl _)

end Cryptopals.SEAClassicRootBoundary
