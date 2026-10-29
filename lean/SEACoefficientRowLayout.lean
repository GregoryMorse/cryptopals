import SEACoefficientRowPrograms
import SEAHeightProgramTotal
import SEAHeightProgramReachedMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Every coefficient row contains exactly one manual inverse. Its beforeInverse
is integer polynomial arithmetic and its afterInverse is total arithmetic and
normalization. The split is checked against the literal source schedule. -/
namespace Cryptopals.SEACoefficientRowLayout

open SEAHeightProgram SEACoefficientRowPrograms SEAClassicRawSyntax

def inverseIndex : Row → Nat
  | .seed _ => 2
  | .direct | .ode | .logarithm => 8
  | .exponential => 0

def operand : Row → Nat
  | .seed _ => 7
  | .direct | .ode | .logarithm => 13
  | .exponential => 5

def beforeInverse (row : Row) := (code row).take (inverseIndex row)
def afterInverse (row : Row) := (code row).drop (inverseIndex row+1)

def Raw : Operation → Prop
  | .constant _ | .neg | .add | .sub | .mul => True
  | _ => False

def Total (operation : Operation) : Prop := Raw operation ∨ operation=.normalize

def integer : Operation → Int → Int → Int
  | .constant n,_,_ => n
  | .neg,left,_ => -left
  | .add,left,right => left+right
  | .sub,left,right => left-right
  | .mul,left,right => left*right
  | _,_,_ => 0

def denominator (row : Row) (input : Environment) : Int :=
  match row with
  | .seed n => n
  | .direct => (input 5-2)*(2*input 5+3)
  | .ode => 2*input 5+1
  | .logarithm => (2*input 5+1)*(2*input 5+2)
  | .exponential => input 5

theorem code_split (row : Row) : code row=beforeInverse row++⟨.inverse,operand row,0⟩::afterInverse row := by
  cases row <;> rfl

theorem prefix_length (row : Row) : (beforeInverse row).length=inverseIndex row := by cases row <;> rfl

theorem prefix_raw (row : Row) : ∀ instruction ∈ beforeInverse row, Raw instruction.operation := by
  cases row <;> simp [beforeInverse,inverseIndex,code,Raw]

theorem suffix_total (row : Row) : ∀ instruction ∈ afterInverse row, Total instruction.operation := by
  cases row <;> simp [afterInverse,inverseIndex,code,Total,Raw]

theorem primitive_total (csharp : Bool) (p : Nat) (operation : Operation) (allowed : Total operation)
    (left right : Int) (state : Unit) :
    ∃ value, ((runtime csharp p).execute operation left right state).value=some value := by
  rcases allowed with allowed | rfl
  · cases operation <;> simp only [Raw] at allowed
    all_goals first | contradiction | exact ⟨_,rfl⟩
  · exact ⟨_,rfl⟩

theorem primitive_integer (csharp : Bool) (p : Nat) (operation : Operation) (allowed : Raw operation)
    (left right : Int) (state : Unit) (answer : Int)
    (returned : ((runtime csharp p).execute operation left right state).value=some answer) :
    answer=integer operation left right := by
  cases operation <;> simp only [Raw] at allowed
  all_goals first | contradiction | (cases Option.some.inj returned; rfl)

theorem prefix_total (csharp : Bool) (p : Nat) (row : Row) (input : Environment) :
    ∃ after, (run (runtime csharp p) (beforeInverse row) 6 input ()).value=some after := by
  apply SEAHeightProgramTotal.run_total
  intro instruction member left right state
  exact primitive_total csharp p instruction.operation (Or.inl (prefix_raw row instruction member)) left right state

theorem suffix_returns (csharp : Bool) (p : Nat) (row : Row) (input : Environment) :
    ∃ after, (run (runtime csharp p) (afterInverse row) (6+inverseIndex row+1) input ()).value=some after := by
  apply SEAHeightProgramTotal.run_total
  intro instruction member left right state
  exact primitive_total csharp p instruction.operation (suffix_total row instruction member) left right state

theorem prefix_integer (csharp : Bool) (p : Nat) (row : Row) (input answer : Environment)
    (returned : (run (runtime csharp p) (beforeInverse row) 6 input ()).value=some answer) :
    answer=SEAHeightProgramSemantics.evaluate integer (beforeInverse row) 6 input := by
  exact SEAHeightProgramReachedMeaning.run_decodes_reached (runtime csharp p) integer id (beforeInverse row)
    (fun instruction member left right state value found =>
      primitive_integer csharp p instruction.operation (prefix_raw row instruction member) left right state value found)
    6 input answer () returned

end Cryptopals.SEACoefficientRowLayout
