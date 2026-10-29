import SEAClassicControlResults
import SEAClassicPolynomialBridge
import SEAHeightProgramSemanticAppend

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! Successful integer preparation and a once-only suffix interpret the
entire literal field program. Actual sparse matrix derivatives are the
paper's derivatives; the complete regular return has the paper proposal's
fourth/sixth weights and signed coordinate sum. -/
namespace Cryptopals.SEAClassicExecutionMeaning

open SEAHeightProgram SEAHeightProgramSemantics SEAClassicBranchFrames
open SEAClassicTargetValues SEAClassicPolynomialBridge

def mapTarget {A B : Type} (map : A → B) (target : Target A) : Target B :=
  ⟨map target.a,map target.b,map target.sum⟩

theorem map_regular {A B : Type} (map : A → B) (csharp : Bool) (env : Nat → A) :
    mapTarget map (SEAClassicTargetValues.regular csharp env)=
      SEAClassicTargetValues.regular csharp (fun i => map (env i)) := by
  cases csharp <;> rfl

def fieldInput (q : Parameters) [Fact (Nat.Prime q.p)] : Nat → ZMod q.p :=
  SEAClassicFieldProgram.initial (q.a : ZMod q.p) (q.b : ZMod q.p) (q.g : ZMod q.p)

theorem initial_field (q : Parameters) [Fact (Nat.Prime q.p)] :
    (fun i => (initialFrame q i : ZMod q.p))=fieldInput q := by
  funext i
  unfold initialFrame SEAClassicTargetWork.initial fieldInput SEAClassicFieldProgram.initial
  split_ifs <;> simp

theorem preparation_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment)
    (returned : (prepare q ()).value=some ready) :
    (fun i => (ready i : ZMod q.p))=evaluate
      (SEAClassicFieldProgram.operation (matrixPartial q.coefficients))
      (SEAClassicBranchLayout.prepare q.csharp q.ell q.s) 3 (fieldInput q) := by
  have result := run_decodes (runtime q) (SEAClassicRawSemantics.mathematical q.p q.coefficients)
    (fun value : Int => (value : ZMod q.p))
    (SEAClassicRawSemantics.meaning q.csharp q.p q.bits q.coefficients.length q.columns q.coefficients)
    (SEAClassicBranchLayout.prepare q.csharp q.ell q.s) 3 (initialFrame q) ready () returned
  rw [initial_field,raw_operation] at result
  exact result

theorem suffix_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (regular : Bool) (ready after : Environment)
    (returned : (branch q regular ready ()).value=some after) :
    (fun i => (after i : ZMod q.p))=evaluate
      (SEAClassicFieldProgram.operation (matrixPartial q.coefficients))
      (SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s) (SEAClassicBranchLayout.next q.csharp)
      (fun i => (ready i : ZMod q.p)) := by
  have result := run_decodes (runtime q) (SEAClassicRawSemantics.mathematical q.p q.coefficients)
    (fun value : Int => (value : ZMod q.p))
    (SEAClassicRawSemantics.meaning q.csharp q.p q.bits q.coefficients.length q.columns q.coefficients)
    (SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s) (SEAClassicBranchLayout.next q.csharp)
    ready after () returned
  rw [raw_operation] at result
  exact result

theorem joined_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (regular : Bool) (ready after : Environment)
    (prepared : (prepare q ()).value=some ready) (returned : (branch q regular ready ()).value=some after) :
    (fun i => (after i : ZMod q.p))=evaluate
      (SEAClassicFieldProgram.operation (matrixPartial q.coefficients))
      (SEAClassicBranchLayout.prepare q.csharp q.ell q.s++SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s)
      3 (fieldInput q) := by
  have result := suffix_meaning q regular ready after returned
  rw [preparation_meaning q ready prepared,← SEAClassicBranchLayout.prepare_next q.csharp q.ell q.s,
    ← SEAHeightProgramSemanticAppend.evaluate_append] at result
  exact result

theorem regular_paper_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (ready after : Environment)
    (prepared : (prepare q ()).value=some ready) (returned : (branch q true ready ()).value=some after) :
    mapTarget (fun value : Int => (value : ZMod q.p)) (SEAClassicTargetValues.regular q.csharp after)=
      SEAClassicFieldProgram.regularPaper (matrixPartial q.coefficients) q.ell q.s
        (q.a : ZMod q.p) (q.b : ZMod q.p) (q.g : ZMod q.p) := by
  rw [map_regular,joined_meaning q true ready after prepared returned]
  exact SEAClassicFieldProgram.regular_exact (matrixPartial q.coefficients) q.csharp q.ell q.s _ _ _

theorem regular_paper_components (q : Parameters) [Fact (Nat.Prime q.p)] (ready after : Environment)
    (prepared : (prepare q ()).value=some ready) (returned : (branch q true ready ()).value=some after) :
    let source := SEAClassicTargetValues.regular q.csharp after
    let proposal := SEAElkiesProposalProgram59.genericProposal
      (SEAElkiesProposalProgram59.fieldArithmetic (Int.castRingHom (ZMod q.p)) (relation q.coefficients))
      q.ell q.s (q.a : ZMod q.p) (q.b : ZMod q.p) (q.g : ZMod q.p)
    (source.a : ZMod q.p)=proposal.a ∧ (source.b : ZMod q.p)=proposal.b ∧ (source.sum : ZMod q.p)=proposal.coordinateSum := by
  have result := regular_paper_meaning q ready after prepared returned
  change mapTarget _ _=let proposal := SEAElkiesProposalProgram59.genericProposal
    (SEAClassicFieldProgram.paper (matrixPartial q.coefficients)) q.ell q.s
      (q.a : ZMod q.p) (q.b : ZMod q.p) (q.g : ZMod q.p); ⟨proposal.a,proposal.b,proposal.coordinateSum⟩ at result
  rw [paper_arithmetic] at result
  exact ⟨congrArg Target.a result,congrArg Target.b result,congrArg Target.sum result⟩

end Cryptopals.SEAClassicExecutionMeaning
