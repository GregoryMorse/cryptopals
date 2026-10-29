import SEAHeightProgramTotal
import SEAClassicControlWork

set_option autoImplicit false

/-! Once a root has returned, both sign values are evaluated and the
manual ordered pair returns one or two candidates. No inverse or bounded
search is hidden in this last stage. -/
namespace Cryptopals.SEAClassicSignTotal

open SEAHeightProgram SEAStateResult SEAClassicBranchFrames SEAClassicTargetValues

def SignOperation : SEAClassicRawSyntax.Operation → Prop
  | .constant _ | .neg | .mul | .normalize | .modularPower _ => True
  | _ => False

theorem primitive_total (q : Parameters) (op : SEAClassicRawSyntax.Operation) (allowed : SignOperation op)
    (left right : Int) (state : Unit) : ∃ value, ((runtime q).execute op left right state).value=some value := by
  change ∃ value, (SEAClassicRawWork.execute q.csharp q.p q.coefficients op left right state).value=some value
  cases op <;> simp_all [SignOperation,SEAClassicRawWork.execute]

theorem source_sign_operations (csharp : Bool) (ell s : Nat) :
    ∀ instruction ∈ SEAClassicBranchLayout.signs csharp ell s, SignOperation instruction.operation := by
  cases csharp <;> simp [SEAClassicBranchLayout.signs,SEAClassicTargetProgram.pythonSignsCode,
    SEAClassicTargetProgram.csharpSignsCode,SignOperation]

theorem signs_total (q : Parameters) (ready : Environment) (root : Int) (state : Unit) :
    ∃ after, (signs q ready root state).value=some after :=
  SEAHeightProgramTotal.run_total (runtime q) (SEAClassicBranchLayout.signs q.csharp q.ell q.s)
    (fun instruction member => primitive_total q instruction.operation (source_sign_operations q.csharp q.ell q.s instruction member))
    (SEAClassicBranchLayout.rootRegister q.csharp+1)
    (Function.update ready (SEAClassicBranchLayout.rootRegister q.csharp) root) state

theorem after_root_total (q : Parameters) (ready : Environment) (root : Int) (state : Unit) :
    ∃ after, (signs q ready root state).value=some after ∧
      (SEAClassicControlWork.afterRoot q ready root state).value=some (signed q.csharp after) ∧
      1 ≤ (signed q.csharp after).length ∧ (signed q.csharp after).length ≤ 2 := by
  obtain ⟨after,found⟩ := signs_total q ready root state
  refine ⟨after,found,?_,?_,?_⟩
  · change (bind (signs q ready root) (fun after => SEAClassicControlWork.signsReturn q after) state).value=_
    simp only [SEAStateResult.bind,found]
    rfl
  · rw [signed_length]; split_ifs <;> omega
  · rw [signed_length]; split_ifs <;> omega

end Cryptopals.SEAClassicSignTotal
