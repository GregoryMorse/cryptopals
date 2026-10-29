import SEAClassicExecutionMeaning
import SEAClassicExceptionalProgram

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! The mathematical meaning of the actual returned exceptional root and
both source signs. These are value theorems; the separate complete cost
bound needs no successful execution transcript as a premise. -/
namespace Cryptopals.SEAClassicWholeMeaning

open SEAHeightProgram SEAHeightProgramSemantics SEAClassicBranchFrames
open SEAClassicPolynomialBridge SEAClassicExecutionMeaning

attribute [local irreducible] evaluate

noncomputable def exceptionalModel (q : Parameters) [Fact (Nat.Prime q.p)] :
    SEAClassicExceptionalProgram.Data (ZMod q.p) :=
  SEAClassicExceptionalProgram.model (matrixPartial q.coefficients) q.ell q.s
    (q.a : ZMod q.p) (q.b : ZMod q.p) (q.g : ZMod q.p)

noncomputable def regularModel (q : Parameters) [Fact (Nat.Prime q.p)] :
    SEAClassicTargetValues.Target (ZMod q.p) :=
  SEAClassicFieldProgram.regularPaper (matrixPartial q.coefficients) q.ell q.s
    (q.a : ZMod q.p) (q.b : ZMod q.p) (q.g : ZMod q.p)

theorem exceptional_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (ready raw : Environment)
    (prepared : (prepare q ()).value=some ready) (returned : (branch q false ready ()).value=some raw) :
    SEAClassicExceptionalProgram.project q.csharp (fun i => (raw i : ZMod q.p))=exceptionalModel q := by
  rw [joined_meaning q false ready raw prepared returned]
  exact SEAClassicExceptionalProgram.compute_exact (matrixPartial q.coefficients) q.csharp q.ell q.s _ _ _

theorem fourth_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (ready raw : Environment)
    (prepared : (prepare q ()).value=some ready) (returned : (branch q false ready ()).value=some raw) :
    (raw (SEAClassicExceptionalProgram.fourthRegister q.csharp) : ZMod q.p)=(exceptionalModel q).fourth :=
  congrArg SEAClassicExceptionalProgram.Data.fourth (exceptional_meaning q ready raw prepared returned)

theorem root_argument_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (ready raw : Environment)
    (prepared : (prepare q ()).value=some ready) (returned : (branch q false ready ()).value=some raw) :
    (raw (SEAClassicRootBoundary.argumentRegister q) : ZMod q.p)=(exceptionalModel q).argument :=
  congrArg SEAClassicExceptionalProgram.Data.argument (exceptional_meaning q ready raw prepared returned)

theorem root_sound (q : Parameters) [Fact (Nat.Prime q.p)] (raw : Environment) (root : Int)
    (returned : (SEAClassicRootBoundary.root q raw q.p.size ()).value=some (some root)) :
    (root : ZMod q.p)^2=(raw (SEAClassicRootBoundary.argumentRegister q) : ZMod q.p) := by
  obtain ⟨natural,found,same⟩ := (SEAClassicRootBoundary.root_some_iff q raw q.p.size () root).mp returned
  have square := (SEAModularRootCorrespondence.returned_root_sound q.csharp q.p q.p.size
    (raw (SEAClassicRootBoundary.argumentRegister q)) natural found).1
  simpa only [← same,Int.cast_natCast] using square

theorem exceptional_root_sound (q : Parameters) [Fact (Nat.Prime q.p)] (ready raw : Environment) (root : Int)
    (prepared : (prepare q ()).value=some ready) (rawReturned : (branch q false ready ()).value=some raw)
    (rootReturned : (SEAClassicRootBoundary.root q raw q.p.size ()).value=some (some root)) :
    (root : ZMod q.p)^2=(exceptionalModel q).argument :=
  (root_sound q raw root rootReturned).trans (root_argument_meaning q ready raw prepared rawReturned)

theorem nonsquare_iff (q : Parameters) [Fact (Nat.Prime q.p)] (large : 2<q.p) (ready raw : Environment)
    (prepared : (prepare q ()).value=some ready) (rawReturned : (branch q false ready ()).value=some raw) :
    (SEAClassicRootBoundary.root q raw q.p.size ()).value=some none ↔ ¬IsSquare (exceptionalModel q).argument := by
  rw [SEAClassicRootBoundary.root_none_iff,SEAModularRootCorrespondence.none_iff_nonsquare q.csharp q.p large]
  rw [root_argument_meaning q ready raw prepared rawReturned]

theorem sign_meaning (q : Parameters) [Fact (Nat.Prime q.p)] (raw after : Environment) (root : Int)
    (returned : (signs q raw root ()).value=some after) :
    (fun i => (after i : ZMod q.p))=evaluate (SEAClassicFieldProgram.operation (matrixPartial q.coefficients))
      (SEAClassicBranchLayout.signs q.csharp q.ell q.s) (SEAClassicBranchLayout.rootRegister q.csharp+1)
      (Function.update (fun i => (raw i : ZMod q.p)) (SEAClassicBranchLayout.rootRegister q.csharp) (root : ZMod q.p)) := by
  have result := run_decodes (runtime q) (SEAClassicRawSemantics.mathematical q.p q.coefficients)
    (fun value : Int => (value : ZMod q.p))
    (SEAClassicRawSemantics.meaning q.csharp q.p q.bits q.coefficients.length q.columns q.coefficients)
    (SEAClassicBranchLayout.signs q.csharp q.ell q.s) (SEAClassicBranchLayout.rootRegister q.csharp+1)
    (Function.update raw (SEAClassicBranchLayout.rootRegister q.csharp) root) after () returned
  rw [update_decode,raw_operation] at result
  exact result

theorem sign_components (q : Parameters) [Fact (Nat.Prime q.p)] (raw after : Environment) (root : Int)
    (returned : (signs q raw root ()).value=some after) :
    (after (SEAClassicTargetValues.signA q.csharp) : ZMod q.p)=
        -3*(q.ell : ZMod q.p)^4*(raw (SEAClassicExceptionalProgram.fourthRegister q.csharp) : ZMod q.p) ∧
      (after (SEAClassicTargetValues.signPlus q.csharp) : ZMod q.p)=2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) ∧
      (after (SEAClassicTargetValues.signMinus q.csharp) : ZMod q.p)= -2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) := by
  have result := SEAClassicExceptionalProgram.sign_fields (matrixPartial q.coefficients) q.csharp q.ell q.s
    (fun i => (raw i : ZMod q.p)) (root : ZMod q.p)
  dsimp only at result
  rw [← sign_meaning q raw after root returned] at result
  exact result

theorem exceptional_sign_components (q : Parameters) [Fact (Nat.Prime q.p)] (ready raw after : Environment) (root : Int)
    (prepared : (prepare q ()).value=some ready) (rawReturned : (branch q false ready ()).value=some raw)
    (signReturned : (signs q raw root ()).value=some after) :
    (after (SEAClassicTargetValues.signA q.csharp) : ZMod q.p)= -3*(q.ell : ZMod q.p)^4*(exceptionalModel q).fourth ∧
      (after (SEAClassicTargetValues.signPlus q.csharp) : ZMod q.p)=2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) ∧
      (after (SEAClassicTargetValues.signMinus q.csharp) : ZMod q.p)= -2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) := by
  have result := sign_components q raw after root signReturned
  rw [fourth_meaning q ready raw prepared rawReturned] at result
  exact result

theorem signed_coordinates (q : Parameters) [Fact (Nat.Prime q.p)] (after : Environment)
    (target : SEAClassicTargetValues.Target Int) (member : target ∈ SEAClassicTargetValues.signed q.csharp after) :
    (target.a : ZMod q.p)=(after (SEAClassicTargetValues.signA q.csharp) : ZMod q.p) ∧
      (target.sum : ZMod q.p)=0 ∧
      ((target.b : ZMod q.p)=(after (SEAClassicTargetValues.signPlus q.csharp) : ZMod q.p) ∨
        (target.b : ZMod q.p)=(after (SEAClassicTargetValues.signMinus q.csharp) : ZMod q.p)) := by
  obtain ⟨value,chosen,same⟩ := List.mem_map.mp member
  subst target
  have choice := (SEAOrderedPairWork.mem_ordered value _ _).mp chosen
  refine ⟨rfl,by simp,?_⟩
  rcases choice with equal | equal
  · exact Or.inl (congrArg (fun value : Int => (value : ZMod q.p)) equal)
  · exact Or.inr (congrArg (fun value : Int => (value : ZMod q.p)) equal)

theorem signed_exact_b (q : Parameters) [Fact (Nat.Prime q.p)] (after : Environment) (candidate : ZMod q.p) :
    (∃ target ∈ SEAClassicTargetValues.signed q.csharp after, (target.b : ZMod q.p)=candidate) ↔
      candidate=(after (SEAClassicTargetValues.signPlus q.csharp) : ZMod q.p) ∨
      candidate=(after (SEAClassicTargetValues.signMinus q.csharp) : ZMod q.p) := by
  constructor
  · rintro ⟨target,member,same⟩
    have choice := (signed_coordinates q after target member).2.2
    rw [same] at choice
    exact choice
  · intro choice
    rcases choice with same | same
    · refine ⟨⟨after (SEAClassicTargetValues.signA q.csharp),after (SEAClassicTargetValues.signPlus q.csharp),0⟩,?_,same.symm⟩
      exact (SEAClassicTargetValues.signed_covers q.csharp after _).mpr (Or.inl rfl)
    · refine ⟨⟨after (SEAClassicTargetValues.signA q.csharp),after (SEAClassicTargetValues.signMinus q.csharp),0⟩,?_,same.symm⟩
      exact (SEAClassicTargetValues.signed_covers q.csharp after _).mpr (Or.inr rfl)

theorem exceptional_signed_coverage (q : Parameters) [Fact (Nat.Prime q.p)]
    (ready raw after : Environment) (root : Int) (candidate : ZMod q.p)
    (prepared : (prepare q ()).value=some ready) (rawReturned : (branch q false ready ()).value=some raw)
    (signReturned : (signs q raw root ()).value=some after) :
    (∃ target ∈ SEAClassicTargetValues.signed q.csharp after, (target.b : ZMod q.p)=candidate) ↔
      candidate=2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) ∨ candidate= -2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) := by
  rw [signed_exact_b]
  have components := exceptional_sign_components q ready raw after root prepared rawReturned signReturned
  rw [components.2.1,components.2.2]

theorem compute_returned_cases (q : Parameters) [Fact (Nat.Prime q.p)] (large : 2<q.p)
    (outputs : List (SEAClassicTargetValues.Target Int))
    (returned : (SEAClassicControlWork.compute q ()).value=some outputs) :
    ∃ ready, (prepare q ()).value=some ready ∧
      ((ready (SEAClassicBranchLayout.djRegister q.csharp)≠0 ∧
          ∃ after, (branch q true ready ()).value=some after ∧
            outputs=[SEAClassicTargetValues.regular q.csharp after] ∧
            mapTarget (fun value : Int => (value : ZMod q.p))
              (SEAClassicTargetValues.regular q.csharp after)=regularModel q) ∨
        (ready (SEAClassicBranchLayout.djRegister q.csharp)=0 ∧
          ∃ raw, (branch q false ready ()).value=some raw ∧ SEANativeRootCounterWork.Allowed q.csharp q.p ∧
            ((outputs=[] ∧ ¬IsSquare (exceptionalModel q).argument) ∨
              ∃ root after, (SEAClassicRootBoundary.root q raw q.p.size ()).value=some (some root) ∧
                (signs q raw root ()).value=some after ∧ outputs=SEAClassicTargetValues.signed q.csharp after ∧
                (root : ZMod q.p)^2=(exceptionalModel q).argument ∧
                (after (SEAClassicTargetValues.signA q.csharp) : ZMod q.p)= -3*(q.ell : ZMod q.p)^4*(exceptionalModel q).fourth ∧
                (after (SEAClassicTargetValues.signPlus q.csharp) : ZMod q.p)=2*(q.ell : ZMod q.p)^6*(root : ZMod q.p) ∧
                (after (SEAClassicTargetValues.signMinus q.csharp) : ZMod q.p)= -2*(q.ell : ZMod q.p)^6*(root : ZMod q.p)))) := by
  obtain ⟨ready,prepared,outcome⟩ := SEAClassicControlResults.whole_branch q outputs returned
  refine ⟨ready,prepared,?_⟩
  rcases outcome with ⟨zero,exceptionalReturned⟩ | ⟨nonzero,regularReturned⟩
  · obtain ⟨raw,rawReturned,allowed,outcomes⟩ := SEAClassicControlResults.exceptional_result q ready outputs exceptionalReturned
    refine Or.inr ⟨zero,raw,rawReturned,allowed,?_⟩
    rcases outcomes with ⟨rootNone,empty⟩ | ⟨root,after,rootReturned,signReturned,same⟩
    · exact Or.inl ⟨empty,(nonsquare_iff q large ready raw prepared rawReturned).mp rootNone⟩
    · exact Or.inr ⟨root,after,rootReturned,signReturned,same,
        exceptional_root_sound q ready raw root prepared rawReturned rootReturned,
        exceptional_sign_components q ready raw after root prepared rawReturned signReturned⟩
  · obtain ⟨after,branchReturned,same⟩ := SEAClassicControlResults.regular_result q ready outputs regularReturned
    exact Or.inl ⟨nonzero,after,branchReturned,same,regular_paper_meaning q ready after prepared branchReturned⟩

end Cryptopals.SEAClassicWholeMeaning
