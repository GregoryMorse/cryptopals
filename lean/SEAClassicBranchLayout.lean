import SEAClassicTargetProgram

set_option autoImplicit false

/-! The source branch boundaries and selected output registers. This
module depends only on syntax, so checking literal positions does not
load the complete arithmetic-cost graph. -/
namespace Cryptopals.SEAClassicBranchLayout

open SEAHeightProgram SEAClassicRawSyntax SEAClassicTargetProgram

def prepare (csharp : Bool) (ell s : Nat) : List (Instruction Operation) :=
  if csharp then csharpPrepareCode ell s else pythonPrepareCode ell s

def suffix (csharp regular : Bool) (ell s : Nat) : List (Instruction Operation) :=
  if csharp then (if regular then csharpRegularCode ell s else csharpExceptionalCode ell s)
  else (if regular then pythonRegularCode ell s else pythonExceptionalCode ell s)

def signs (csharp : Bool) (ell s : Nat) : List (Instruction Operation) :=
  if csharp then csharpSignsCode ell s else pythonSignsCode ell s

def next (csharp : Bool) : Nat := if csharp then 46 else 44
def djRegister (csharp : Bool) : Nat := if csharp then 32 else 30
def rootRegister (csharp : Bool) : Nat := if csharp then 73 else 70
def regularOutputs (csharp : Bool) : List Nat := if csharp then [153,159,165] else [150,156,162]
def signOutputs (csharp : Bool) : List Nat := if csharp then [79,85,91] else [76,82,88]

def NormalizedAt (instructions : List (Instruction Operation)) (start register : Nat) : Prop :=
  ∃ instruction, instructions[register-start]?=some instruction ∧ instruction.operation=.normalize

theorem prepare_next (csharp : Bool) (ell s : Nat) : 3+(prepare csharp ell s).length=next csharp := by
  cases csharp <;> rfl

theorem root_next (csharp : Bool) (ell s : Nat) :
    next csharp+(suffix csharp false ell s).length=rootRegister csharp := by
  cases csharp <;> rfl

theorem prepare_scoped (csharp : Bool) (ell s : Nat) : Scoped 3 (prepare csharp ell s) := by
  cases csharp
  · exact pythonPrepare_scoped ell s
  · exact csharpPrepare_scoped ell s

theorem suffix_scoped (csharp regular : Bool) (ell s : Nat) :
    Scoped (next csharp) (suffix csharp regular ell s) := by
  cases csharp <;> cases regular
  · exact pythonExceptional_scoped ell s
  · exact pythonRegular_scoped ell s
  · exact csharpExceptional_scoped ell s
  · exact csharpRegular_scoped ell s

theorem signs_scoped (csharp : Bool) (ell s : Nat) :
    Scoped (rootRegister csharp+1) (signs csharp ell s) := by
  cases csharp
  · exact pythonSigns_scoped ell s
  · exact csharpSigns_scoped ell s

theorem dj_before_branch (csharp : Bool) : 3 ≤ djRegister csharp ∧ djRegister csharp < next csharp := by
  cases csharp <;> decide

theorem regular_outputs_after_start (csharp : Bool) :
    ∀ register ∈ regularOutputs csharp, next csharp ≤ register := by
  cases csharp <;> intro register member <;>
    simp [regularOutputs,next] at member ⊢ <;> omega

theorem signs_outputs_after_start (csharp : Bool) :
    ∀ register ∈ signOutputs csharp, rootRegister csharp+1 ≤ register := by
  cases csharp <;> intro register member <;>
    simp [signOutputs,rootRegister] at member ⊢ <;> omega

theorem dj_normalized (csharp : Bool) (ell s : Nat) :
    NormalizedAt (prepare csharp ell s) 3 (djRegister csharp) := by
  cases csharp
  · exact ⟨⟨.normalize,29,0⟩,rfl,rfl⟩
  · exact ⟨⟨.normalize,31,0⟩,rfl,rfl⟩

theorem regular_outputs_normalized (csharp : Bool) (ell s : Nat) :
    ∀ register ∈ regularOutputs csharp,
      NormalizedAt (suffix csharp true ell s) (next csharp) register := by
  cases csharp
  · intro register member
    simp only [regularOutputs,Bool.false_eq_true,ite_false,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl | rfl | rfl
    · exact ⟨⟨.normalize,149,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,155,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,161,0⟩,rfl,rfl⟩
  · intro register member
    simp only [regularOutputs,ite_true,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl | rfl | rfl
    · exact ⟨⟨.normalize,152,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,158,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,164,0⟩,rfl,rfl⟩

theorem signs_outputs_normalized (csharp : Bool) (ell s : Nat) :
    ∀ register ∈ signOutputs csharp,
      NormalizedAt (signs csharp ell s) (rootRegister csharp+1) register := by
  cases csharp
  · intro register member
    simp only [signOutputs,Bool.false_eq_true,ite_false,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl | rfl | rfl
    · exact ⟨⟨.normalize,75,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,81,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,87,0⟩,rfl,rfl⟩
  · intro register member
    simp only [signOutputs,ite_true,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl | rfl | rfl
    · exact ⟨⟨.normalize,78,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,84,0⟩,rfl,rfl⟩
    · exact ⟨⟨.normalize,90,0⟩,rfl,rfl⟩

end Cryptopals.SEAClassicBranchLayout
