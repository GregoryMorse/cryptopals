import SEAElkiesRootCandidateWork
import SEAElkiesRootPairWork
import SEAModularRootCorrespondence

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! Complete quadratic extraction. The square-root budget is the original
field bit length. Rejection and exhaustion retain their work and execute
no inverse. A returned square root causes the negative candidate and then
the positive candidate, each with a distinct manual inverse invocation. -/
namespace Cryptopals.SEAElkiesQuadraticRootWork

open SchoofCrtStepWork SEAElkiesRootDiscriminantWork

structure Report where
  value : Option (List Int)
  work : Nat
  inverseCalls : Nat

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) : Report :=
  let disc := SEAElkiesRootDiscriminantWork.value constant linear
  let first := SEAElkiesRootDiscriminantWork.cost constant linear
  let square := SEAModularRootEntryWork.compute csharp p p.size disc
  match square.value with
  | .error () => ⟨none,first+square.work+2,0⟩
  | .ok none => ⟨none,first+square.work+2,0⟩
  | .ok (some root) =>
      let negative := SEAElkiesRootCandidateWork.compute csharp p true linear root
      match negative.value with
      | none => ⟨none,first+square.work+negative.work+3,1⟩
      | some left =>
          let positive := SEAElkiesRootCandidateWork.compute csharp p false linear root
          match positive.value with
          | none => ⟨none,first+square.work+negative.work+positive.work+4,2⟩
          | some right => ⟨some (SEAElkiesRootPairWork.values left right),
              first+square.work+negative.work+positive.work+SEAElkiesRootPairWork.cost left right+8,2⟩

def budget (csharp : Bool) (p : Nat) : Nat :=
  SEAElkiesRootDiscriminantWork.budget p+
    SEAModularRootEntryWork.budget csharp p p.size (rawBits p)+
    2*SEAElkiesRootCandidateWork.budget p+SEAElkiesRootPairWork.budget p.size+8

attribute [local irreducible] SEAModularRootEntryWork.compute SEAElkiesRootCandidateWork.compute

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int)
    (hc : constant.natAbs.size≤p.size) (hb : linear.natAbs.size≤p.size) :
    (compute csharp p constant linear).work≤budget csharp p := by
  have discriminant := SEAElkiesRootDiscriminantWork.complete_cost p constant linear hc hb
  have square := SEAModularRootEntryWork.complete_cost csharp p p.size (rawBits p)
    (SEAElkiesRootDiscriminantWork.value constant linear) (Nat.le_refl _) (input_bits p constant linear hc hb)
  unfold compute
  dsimp only
  cases squareReturned : (SEAModularRootEntryWork.compute csharp p p.size
      (SEAElkiesRootDiscriminantWork.value constant linear)).value with
  | error error => cases error; dsimp only; unfold budget; omega
  | ok result =>
      cases result with
      | none => dsimp only; unfold budget; omega
      | some root =>
          have rootRange := (SEAModularRootCorrespondence.returned_root_sound csharp p p.size
            (SEAElkiesRootDiscriminantWork.value constant linear) root squareReturned).2
          have negative := SEAElkiesRootCandidateWork.complete_cost csharp p (Fact.out : Nat.Prime p).pos true linear root hb rootRange
          have positive := SEAElkiesRootCandidateWork.complete_cost csharp p (Fact.out : Nat.Prime p).pos false linear root hb rootRange
          dsimp only
          cases leftReturned : (SEAElkiesRootCandidateWork.compute csharp p true linear root).value with
          | none => dsimp only; unfold budget; omega
          | some left =>
              dsimp only
              cases rightReturned : (SEAElkiesRootCandidateWork.compute csharp p false linear root).value with
              | none => dsimp only; unfold budget; omega
              | some right =>
                  have hl := SEAElkiesRootCandidateWork.returned_canonical csharp p (Fact.out : Nat.Prime p).pos true linear root left leftReturned
                  have hr := SEAElkiesRootCandidateWork.returned_canonical csharp p (Fact.out : Nat.Prime p).pos false linear root right rightReturned
                  have pair := SEAElkiesRootPairWork.complete_cost left right p.size
                    (canonical_bits left p p.size hl (Nat.le_refl _)) (canonical_bits right p p.size hr (Nat.le_refl _))
                  dsimp only
                  unfold budget
                  omega

theorem returned_inputs (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) :
    ∃ root left right,
      (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.ok (some root) ∧
      (SEAElkiesRootCandidateWork.compute csharp p true linear root).value=some left ∧
      (SEAElkiesRootCandidateWork.compute csharp p false linear root).value=some right ∧
      roots=SEAElkiesRootPairWork.values left right := by
  unfold compute at returned
  dsimp only at returned
  cases squareReturned : (SEAModularRootEntryWork.compute csharp p p.size
      (SEAElkiesRootDiscriminantWork.value constant linear)).value with
  | error error => cases error; rw [squareReturned] at returned; cases returned
  | ok result =>
      cases result with
      | none => rw [squareReturned] at returned; cases returned
      | some root =>
          rw [squareReturned] at returned
          dsimp only at returned
          cases leftReturned : (SEAElkiesRootCandidateWork.compute csharp p true linear root).value with
          | none => rw [leftReturned] at returned; cases returned
          | some left =>
              rw [leftReturned] at returned
              dsimp only at returned
              cases rightReturned : (SEAElkiesRootCandidateWork.compute csharp p false linear root).value with
              | none => rw [rightReturned] at returned; cases returned
              | some right =>
                  rw [rightReturned] at returned
                  exact ⟨root,left,right,rfl,leftReturned,rightReturned,(Option.some.inj returned).symm⟩

theorem inverse_calls_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) :
    (compute csharp p constant linear).inverseCalls≤2 := by
  unfold compute
  dsimp only
  split <;> (try dsimp only)
  · omega
  · omega
  · split <;> (try dsimp only)
    · omega
    · split <;> (try dsimp only) <;> omega

theorem returned_two_inverse_calls (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) :
    (compute csharp p constant linear).inverseCalls=2 := by
  obtain ⟨root,left,right,square,negative,positive,_⟩ := returned_inputs csharp p constant linear roots returned
  simp only [compute,square,negative,positive]

theorem rejected_square_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int)
    (rejected : (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.ok none) :
    compute csharp p constant linear=⟨none,SEAElkiesRootDiscriminantWork.cost constant linear+
      (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).work+2,0⟩ := by
  simp only [compute,rejected]

theorem exhausted_square_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int)
    (exhausted : (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.error ()) :
    compute csharp p constant linear=⟨none,SEAElkiesRootDiscriminantWork.cost constant linear+
      (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).work+2,0⟩ := by
  simp only [compute,exhausted]

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) :
    (compute false p constant linear).value=(compute true p constant linear).value := by
  unfold compute
  dsimp only
  rw [SEAModularRootCorrespondence.host_output_agreement p p.size]
  cases (SEAModularRootEntryWork.compute true p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value with
  | error error => cases error; rfl
  | ok result =>
      cases result with
      | none => rfl
      | some root =>
          dsimp only
          rw [SEAElkiesRootCandidateWork.host_agreement p (Fact.out : Nat.Prime p).pos true linear root]
          cases (SEAElkiesRootCandidateWork.compute true p true linear root).value with
          | none => rfl
          | some left =>
              dsimp only
              rw [SEAElkiesRootCandidateWork.host_agreement p (Fact.out : Nat.Prime p).pos false linear root]
              cases (SEAElkiesRootCandidateWork.compute true p false linear root).value <;> rfl

theorem square_success_returns (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (constant linear : Int) (root : Nat)
    (square : (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.ok (some root)) :
    ∃ roots,(compute csharp p constant linear).value=some roots := by
  obtain ⟨left,negative⟩ := SEAElkiesRootCandidateWork.prime_succeeds csharp p large true linear root
  obtain ⟨right,positive⟩ := SEAElkiesRootCandidateWork.prime_succeeds csharp p large false linear root
  exact ⟨SEAElkiesRootPairWork.values left right,by simp only [compute,square,negative,positive]⟩

end Cryptopals.SEAElkiesQuadraticRootWork
