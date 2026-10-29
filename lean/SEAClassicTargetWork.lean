import SEAClassicTargetProgram
import SEAClassicRawSemantics

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1800000

/-! Complete raw scalar stages, including unsuccessful prefixes. The
regular route and exceptional root argument start from original signed
inputs. The post-root stage uses only the already derived frame and a
root-width bound; no square-root execution or work bound is assumed here. -/
namespace Cryptopals.SEAClassicTargetWork

open SEAHeightProgram SEAHeightProgramSemantics SEAClassicRawWork SEAClassicTargetProgram SEAStateResult

def initial (a b g : Int) : Environment := fun i => if i=0 then a else if i=1 then b else if i=2 then g else 0
def inputWidths (aBits bBits gBits : Nat) : Widths := fun i => if i=0 then aBits else if i=1 then bBits else if i=2 then gBits else 0

theorem initial_within (a b g : Int) (aBits bBits gBits : Nat)
    (ha : a.natAbs.size≤aBits) (hb : b.natAbs.size≤bBits) (hg : g.natAbs.size≤gBits) :
    Within (inputWidths aBits bBits gBits) (initial a b g) := by
  intro i
  unfold inputWidths initial
  split_ifs <;> simp_all

def code (csharp regular : Bool) (ell s : Nat) : List (Instruction Operation) :=
  if csharp then csharpPrepareCode ell s++(if regular then csharpRegularCode ell s else csharpExceptionalCode ell s)
  else pythonPrepareCode ell s++(if regular then pythonRegularCode ell s else pythonExceptionalCode ell s)

def metadata (p bits rows columns : Nat) : Arithmetic Operation Unit := arithmetic false p bits rows columns []

def scalarBudget (csharp regular : Bool) (p bits rows columns ell s aBits bBits gBits : Nat) : Nat :=
  budget (metadata p bits rows columns) (code csharp regular ell s) 3 (inputWidths aBits bBits gBits)

def scalarWidths (csharp regular : Bool) (p bits rows columns ell s aBits bBits gBits : Nat) : Widths :=
  propagate (metadata p bits rows columns) (code csharp regular ell s) 3 (inputWidths aBits bBits gBits)

def compute (csharp regular : Bool) (p bits columns : Nat) (input : List (List Int)) (ell s : Nat) (a b g : Int) :
    Action Environment Unit := run (arithmetic csharp p bits input.length columns input) (code csharp regular ell s) 3 (initial a b g)

theorem budget_runtime_independent (csharp : Bool) (p bits rows columns : Nat) (input : List (List Int))
    (instructions : List (Instruction Operation)) (next : Nat) (widths : Widths) :
    budget (arithmetic csharp p bits rows columns input) instructions next widths=
      budget (metadata p bits rows columns) instructions next widths :=
  budget_congr (arithmetic csharp p bits rows columns input) (metadata p bits rows columns) rfl rfl instructions next widths

theorem widths_runtime_independent (csharp : Bool) (p bits rows columns : Nat) (input : List (List Int))
    (instructions : List (Instruction Operation)) (next : Nat) (widths : Widths) :
    propagate (arithmetic csharp p bits rows columns input) instructions next widths=
      propagate (metadata p bits rows columns) instructions next widths :=
  propagate_congr (arithmetic csharp p bits rows columns input) (metadata p bits rows columns) rfl instructions next widths

theorem complete_bounded (csharp regular : Bool) (p bits columns : Nat) (positive : 0<p)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s aBits bBits gBits : Nat) (a b g : Int)
    (ha : a.natAbs.size≤aBits) (hb : b.natAbs.size≤bBits) (hg : g.natAbs.size≤gBits) :
    Bounded (Within (scalarWidths csharp regular p bits input.length columns ell s aBits bBits gBits)) (fun _ => True)
      (scalarBudget csharp regular p bits input.length columns ell s aBits bBits gBits)
      (compute csharp regular p bits columns input ell s a b g) := by
  have body := run_bounded _ _ (safe csharp p bits columns positive input bounded)
    (code csharp regular ell s) 3 (inputWidths aBits bBits gBits) (initial a b g) (initial_within a b g aBits bBits gBits ha hb hg)
  rw [budget_runtime_independent,widths_runtime_independent] at body
  exact body

theorem every_prefix_bounded (csharp regular : Bool) (p bits columns : Nat) (positive : 0<p)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s aBits bBits gBits : Nat) (a b g : Int)
    (ha : a.natAbs.size≤aBits) (hb : b.natAbs.size≤bBits) (hg : g.natAbs.size≤gBits)
    (front back : List (Instruction Operation)) (split : code csharp regular ell s=front++back) :
    Bounded (Within (propagate (metadata p bits input.length columns) front 3 (inputWidths aBits bBits gBits))) (fun _ => True)
      (scalarBudget csharp regular p bits input.length columns ell s aBits bBits gBits)
      (run (arithmetic csharp p bits input.length columns input) front 3 (initial a b g)) := by
  have body := run_bounded _ _ (safe csharp p bits columns positive input bounded) front 3 (inputWidths aBits bBits gBits)
    (initial a b g) (initial_within a b g aBits bBits gBits ha hb hg)
  rw [budget_runtime_independent,widths_runtime_independent] at body
  apply bounded_mono _ _ _ _ _ body
  unfold scalarBudget
  rw [split]
  exact prefix_budget _ front back 3 _

def rootRegister (csharp : Bool) : Nat := if csharp then 73 else 70
def rootArgumentRegister (csharp : Bool) : Nat := rootRegister csharp-1
def signsCode (csharp : Bool) (ell s : Nat) : List (Instruction Operation) :=
  if csharp then csharpSignsCode ell s else pythonSignsCode ell s

def signsWidths (csharp : Bool) (p bits rows columns ell s aBits bBits gBits : Nat) : Widths :=
  Function.update (scalarWidths csharp false p bits rows columns ell s aBits bBits gBits) (rootRegister csharp) p.size

def signsBudget (csharp : Bool) (p bits rows columns ell s aBits bBits gBits : Nat) : Nat :=
  budget (metadata p bits rows columns) (signsCode csharp ell s) (rootRegister csharp+1)
    (signsWidths csharp p bits rows columns ell s aBits bBits gBits)

def computeSigns (csharp : Bool) (p bits columns : Nat) (input : List (List Int)) (ell s : Nat) (ready : Environment) (root : Int) :
    Action Environment Unit := run (arithmetic csharp p bits input.length columns input) (signsCode csharp ell s)
      (rootRegister csharp+1) (Function.update ready (rootRegister csharp) root)

theorem root_slot (csharp : Bool) (ell s : Nat) : rootRegister csharp=3+(code csharp false ell s).length := by
  cases csharp <;> simp [rootRegister,code,pythonPrepare_count,pythonExceptional_count,csharpPrepare_count,csharpExceptional_count]

theorem returned_argument_height (csharp : Bool) (p bits columns : Nat) (positive : 0<p)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s aBits bBits gBits : Nat) (a b g : Int)
    (ha : a.natAbs.size≤aBits) (hb : b.natAbs.size≤bBits) (hg : g.natAbs.size≤gBits)
    (state : Unit) (ready : Environment) (returned : (compute csharp false p bits columns input ell s a b g state).value=some ready) :
    (ready (rootArgumentRegister csharp)).natAbs.size≤
      scalarWidths csharp false p bits input.length columns ell s aBits bBits gBits (rootArgumentRegister csharp) :=
  ((complete_bounded csharp false p bits columns positive input bounded ell s aBits bBits gBits a b g ha hb hg).2
    state True.intro).2 ready returned (rootArgumentRegister csharp)

theorem signs_bounded (csharp : Bool) (p bits columns : Nat) (positive : 0<p)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s aBits bBits gBits : Nat) (ready : Environment)
    (valid : Within (scalarWidths csharp false p bits input.length columns ell s aBits bBits gBits) ready)
    (root : Int) (rootBound : root.natAbs.size≤p.size) :
    Bounded (Within (propagate (metadata p bits input.length columns) (signsCode csharp ell s) (rootRegister csharp+1)
      (signsWidths csharp p bits input.length columns ell s aBits bBits gBits))) (fun _ => True)
      (signsBudget csharp p bits input.length columns ell s aBits bBits gBits)
      (computeSigns csharp p bits columns input ell s ready root) := by
  have frame := update_within _ ready valid (rootRegister csharp) p.size root rootBound
  have body := run_bounded _ _ (safe csharp p bits columns positive input bounded) (signsCode csharp ell s) (rootRegister csharp+1)
    _ (Function.update ready (rootRegister csharp) root) frame
  rw [budget_runtime_independent,widths_runtime_independent] at body
  exact body

theorem returned_field_values (csharp regular : Bool) (p bits columns : Nat) [Fact (Nat.Prime p)]
    (input : List (List Int)) (ell s : Nat) (a b g : Int) (state : Unit) (answer : Environment)
    (returned : (compute csharp regular p bits columns input ell s a b g state).value=some answer) :
    (fun i => (answer i : ZMod p))=evaluate (SEAClassicRawSemantics.mathematical p input)
      (code csharp regular ell s) 3 (fun i => (initial a b g i : ZMod p)) :=
  run_decodes _ _ _ (SEAClassicRawSemantics.meaning csharp p bits input.length columns input) _ _ _ _ state returned

theorem returned_signs_values (csharp : Bool) (p bits columns : Nat) [Fact (Nat.Prime p)]
    (input : List (List Int)) (ell s : Nat) (ready answer : Environment) (root : Int) (state : Unit)
    (returned : (computeSigns csharp p bits columns input ell s ready root state).value=some answer) :
    (fun i => (answer i : ZMod p))=evaluate (SEAClassicRawSemantics.mathematical p input)
      (signsCode csharp ell s) (rootRegister csharp+1) (fun i => (Function.update ready (rootRegister csharp) root i : ZMod p)) :=
  run_decodes _ _ _ (SEAClassicRawSemantics.meaning csharp p bits input.length columns input) _ _ _ _ state returned

end Cryptopals.SEAClassicTargetWork
