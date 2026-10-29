import SEARegularTargetProgram
import SEARegularScalarInstance
import SEARegularJetInstance

set_option autoImplicit false

/-! The complete regular target: original signed-input normalization,
guarded scalar preparation, once-only scalar-jet Fourth and scalar finish.
Every repeated partial, attempted division and the final manual inverse is
priced. Rejection retains all preceding work without running the suffix. -/
namespace Cryptopals.SEARegularTargetWork

open SEAStateResult SEAProgramWork SEARegularTargetProgram

def compute (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : Int) : Action (Target (SEARegularScalarInstance.Scalar p)) SEARegularScalarInstance.State :=
  let scalar := SEARegularScalarInstance.arithmetic csharp p positive bits columns input bounded
  let jets := SEARegularJetInstance.arithmetic csharp p positive bits columns input bounded
  bind (SEARegularScalarInstance.inputValue csharp p positive a) fun a =>
    bind (SEARegularScalarInstance.inputValue csharp p positive b) fun b =>
      bind (SEARegularScalarInstance.inputValue csharp p positive g) fun g =>
        bind (run scalar (prepareCode ell s) 3 (tripleInput a b g)) fun before =>
          let ready := prepared before
          bind (select jets (fourthCode ell s) 2
            (pairInput (SEARegularJetInstance.pair g ready.gDot) (SEARegularJetInstance.pair ready.j ready.jDot)) fourthOutput) fun four =>
            bind (run scalar (finishCode ell s) 5
              (finishInput ready.q ready.j ready.h (SEARegularJetInstance.value four) (SEARegularJetInstance.tangent four))) fun after =>
                pure (target after)

def prepareBudget (p bits rows columns ell s : Nat) : Nat :=
  SEAProgramWork.budget (SEARegularScalarInstance.prices p bits rows columns) (prepareCode ell s)
def fourthBudget (p bits rows columns ell s : Nat) : Nat :=
  SEAProgramWork.budget (SEARegularJetInstance.prices p bits rows columns) (fourthCode ell s)+1
def finishBudget (p bits rows columns ell s : Nat) : Nat :=
  SEAProgramWork.budget (SEARegularScalarInstance.prices p bits rows columns) (finishCode ell s)

def budget (csharp : Bool) (p bits rows columns ell s : Nat) (a b g : Int) : Nat :=
  SEARegularScalarInstance.inputBudget csharp p a+
    SEARegularScalarInstance.inputBudget csharp p b+
    SEARegularScalarInstance.inputBudget csharp p g+
    prepareBudget p bits rows columns ell s+fourthBudget p bits rows columns ell s+
    finishBudget p bits rows columns ell s+6

theorem complete_bounded (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : Int) :
    Bounded (fun _ => True) (fun _ => True) (budget csharp p bits input.length columns ell s a b g)
      (compute csharp p positive bits columns input bounded ell s a b g) := by
  let scalar := SEARegularScalarInstance.arithmetic csharp p positive bits columns input bounded
  let jets := SEARegularJetInstance.arithmetic csharp p positive bits columns input bounded
  have scalarSafe := SEARegularScalarInstance.safe csharp p positive bits columns input bounded
  have jetsSafe := SEARegularJetInstance.safe csharp p positive bits columns input bounded
  have body := bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _
    (SEARegularScalarInstance.inputValue csharp p positive a) _ (SEARegularScalarInstance.input_closed csharp p positive a)
    (fun a _ => bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _
      (SEARegularScalarInstance.inputValue csharp p positive b) _ (SEARegularScalarInstance.input_closed csharp p positive b)
      (fun b _ => bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _
        (SEARegularScalarInstance.inputValue csharp p positive g) _ (SEARegularScalarInstance.input_closed csharp p positive g)
        (fun g _ => bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _
          (run scalar (prepareCode ell s) 3 (tripleInput a b g)) _
          (run_bounded scalar _ scalarSafe _ _ _)
          (fun before _ => bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _
            (select jets (fourthCode ell s) 2
              (pairInput (SEARegularJetInstance.pair g (prepared before).gDot)
                (SEARegularJetInstance.pair (prepared before).j (prepared before).jDot)) fourthOutput) _
            (select_bounded jets _ jetsSafe _ _ _ _)
            (fun four _ => bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ 0
              (run scalar (finishCode ell s) 5
                (finishInput (prepared before).q (prepared before).j (prepared before).h
                  (SEARegularJetInstance.value four) (SEARegularJetInstance.tangent four))) _
              (run_bounded scalar _ scalarSafe _ _ _)
              (fun after _ => pure_bounded (fun _ => True) (fun _ => True) (target after) True.intro))))))
  apply bounded_mono _ _ _ _ _ body
  dsimp only [budget,prepareBudget,fourthBudget,finishBudget]
  omega

theorem returned_components (csharp : Bool) (p : Nat) (positive : 0 < p) (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : Int) (state : SEARegularScalarInstance.State)
    (answer : Target (SEARegularScalarInstance.Scalar p))
    (_returned : (compute csharp p positive bits columns input bounded ell s a b g state).value=some answer) :
    SEARegularScalarInstance.Valid p answer.a.val ∧ SEARegularScalarInstance.Valid p answer.b.val ∧
      SEARegularScalarInstance.Valid p answer.sum.val := ⟨answer.a.property,answer.b.property,answer.sum.property⟩

end Cryptopals.SEARegularTargetWork
