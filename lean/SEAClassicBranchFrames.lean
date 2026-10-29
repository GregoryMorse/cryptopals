import SEAClassicBranchLayout
import SEAHeightProgramPositions
import SEAClassicTargetWork

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Once-only preparation and branch-local frames. Every static envelope
uses original inputs; selected normalization instructions establish actual
canonical output ranges without expanding a full arithmetic expression. -/
namespace Cryptopals.SEAClassicBranchFrames

open SEAHeightProgram SEAStateResult SEAClassicRawSyntax

structure Parameters where
  csharp : Bool
  p : Nat
  bits : Nat
  columns : Nat
  coefficients : List (List Int)
  ell : Nat
  s : Nat
  a : Int
  b : Int
  g : Int

def InputBounded (q : Parameters) : Prop := SEAElkiesPartialLayout.InputBounded q.coefficients q.columns q.bits

def runtime (q : Parameters) : Arithmetic Operation Unit :=
  SEAClassicRawWork.arithmetic q.csharp q.p q.bits q.coefficients.length q.columns q.coefficients

def metadata (q : Parameters) : Arithmetic Operation Unit :=
  SEAClassicTargetWork.metadata q.p q.bits q.coefficients.length q.columns

def initialFrame (q : Parameters) : Environment := SEAClassicTargetWork.initial q.a q.b q.g
def initialHeights (q : Parameters) : Widths :=
  SEAClassicTargetWork.inputWidths q.a.natAbs.size q.b.natAbs.size q.g.natAbs.size

def readyHeights (q : Parameters) : Widths := propagate (metadata q)
  (SEAClassicBranchLayout.prepare q.csharp q.ell q.s) 3 (initialHeights q)

def branchHeights (q : Parameters) (regular : Bool) : Widths := propagate (metadata q)
  (SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s) (SEAClassicBranchLayout.next q.csharp) (readyHeights q)

def signsInputHeights (q : Parameters) : Widths :=
  Function.update (branchHeights q false) (SEAClassicBranchLayout.rootRegister q.csharp) q.p.size

def signsHeights (q : Parameters) : Widths := propagate (metadata q)
  (SEAClassicBranchLayout.signs q.csharp q.ell q.s) (SEAClassicBranchLayout.rootRegister q.csharp+1) (signsInputHeights q)

def prepareBudget (q : Parameters) : Nat := budget (metadata q)
  (SEAClassicBranchLayout.prepare q.csharp q.ell q.s) 3 (initialHeights q)

def branchBudget (q : Parameters) (regular : Bool) : Nat := budget (metadata q)
  (SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s) (SEAClassicBranchLayout.next q.csharp) (readyHeights q)

def signsBudget (q : Parameters) : Nat := budget (metadata q)
  (SEAClassicBranchLayout.signs q.csharp q.ell q.s) (SEAClassicBranchLayout.rootRegister q.csharp+1) (signsInputHeights q)

def prepare (q : Parameters) : Action Environment Unit := run (runtime q)
  (SEAClassicBranchLayout.prepare q.csharp q.ell q.s) 3 (initialFrame q)

def branch (q : Parameters) (regular : Bool) (ready : Environment) : Action Environment Unit := run (runtime q)
  (SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s) (SEAClassicBranchLayout.next q.csharp) ready

def signs (q : Parameters) (ready : Environment) (root : Int) : Action Environment Unit := run (runtime q)
  (SEAClassicBranchLayout.signs q.csharp q.ell q.s) (SEAClassicBranchLayout.rootRegister q.csharp+1)
  (Function.update ready (SEAClassicBranchLayout.rootRegister q.csharp) root)

theorem initial_within (q : Parameters) : Within (initialHeights q) (initialFrame q) :=
  SEAClassicTargetWork.initial_within q.a q.b q.g _ _ _ (Nat.le_refl _) (Nat.le_refl _) (Nat.le_refl _)

theorem joined_code (q : Parameters) (regular : Bool) :
    SEAClassicBranchLayout.prepare q.csharp q.ell q.s++SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s=
      SEAClassicTargetWork.code q.csharp regular q.ell q.s := by
  cases h : q.csharp <;> cases regular <;> rfl

theorem joined_heights (q : Parameters) (regular : Bool) :
    branchHeights q regular=SEAClassicTargetWork.scalarWidths q.csharp regular q.p q.bits q.coefficients.length q.columns
      q.ell q.s q.a.natAbs.size q.b.natAbs.size q.g.natAbs.size := by
  unfold branchHeights readyHeights
  rw [← SEAClassicBranchLayout.prepare_next q.csharp q.ell q.s,← propagate_append,joined_code]
  rfl

theorem joined_budget (q : Parameters) (regular : Bool) :
    prepareBudget q+branchBudget q regular=SEAClassicTargetWork.scalarBudget q.csharp regular q.p q.bits
      q.coefficients.length q.columns q.ell q.s q.a.natAbs.size q.b.natAbs.size q.g.natAbs.size := by
  unfold prepareBudget branchBudget readyHeights
  rw [← SEAClassicBranchLayout.prepare_next q.csharp q.ell q.s,← budget_append,joined_code]
  rfl

theorem prepare_bounded (q : Parameters) (positive : 0<q.p) (bounded : InputBounded q) :
    Bounded (Within (readyHeights q)) (fun _ => True) (prepareBudget q) (prepare q) := by
  have body := run_bounded (runtime q) (fun _ => True)
    (SEAClassicRawWork.safe q.csharp q.p q.bits q.columns positive q.coefficients bounded)
    (SEAClassicBranchLayout.prepare q.csharp q.ell q.s) 3 (initialHeights q) (initialFrame q) (initial_within q)
  dsimp only [runtime] at body
  rw [SEAClassicTargetWork.budget_runtime_independent,SEAClassicTargetWork.widths_runtime_independent] at body
  exact body

theorem branch_bounded (q : Parameters) (positive : 0<q.p) (bounded : InputBounded q)
    (regular : Bool) (ready : Environment) (valid : Within (readyHeights q) ready) :
    Bounded (Within (branchHeights q regular)) (fun _ => True) (branchBudget q regular) (branch q regular ready) := by
  have body := run_bounded (runtime q) (fun _ => True)
    (SEAClassicRawWork.safe q.csharp q.p q.bits q.columns positive q.coefficients bounded)
    (SEAClassicBranchLayout.suffix q.csharp regular q.ell q.s) (SEAClassicBranchLayout.next q.csharp) (readyHeights q) ready valid
  dsimp only [runtime] at body
  rw [SEAClassicTargetWork.budget_runtime_independent,SEAClassicTargetWork.widths_runtime_independent] at body
  exact body

theorem signs_bounded (q : Parameters) (positive : 0<q.p) (bounded : InputBounded q)
    (ready : Environment) (valid : Within (branchHeights q false) ready) (root : Int)
    (rootBits : root.natAbs.size≤q.p.size) :
    Bounded (Within (signsHeights q)) (fun _ => True) (signsBudget q) (signs q ready root) := by
  have frame := update_within _ ready valid (SEAClassicBranchLayout.rootRegister q.csharp) q.p.size root rootBits
  have body := run_bounded (runtime q) (fun _ => True)
    (SEAClassicRawWork.safe q.csharp q.p q.bits q.columns positive q.coefficients bounded)
    (SEAClassicBranchLayout.signs q.csharp q.ell q.s) (SEAClassicBranchLayout.rootRegister q.csharp+1)
    (signsInputHeights q) (Function.update ready (SEAClassicBranchLayout.rootRegister q.csharp) root) frame
  dsimp only [runtime] at body
  rw [SEAClassicTargetWork.budget_runtime_independent,SEAClassicTargetWork.widths_runtime_independent] at body
  exact body

theorem normalized_height (q : Parameters) (code : List (Instruction Operation)) (start register : Nat)
    (widths : Widths) (after : start ≤ register)
    (normalized : SEAClassicBranchLayout.NormalizedAt code start register) :
    propagate (metadata q) code start widths register=q.p.size := by
  obtain ⟨instruction,selected,operation⟩ := normalized
  have result := SEAHeightProgramPositions.selected_height (metadata q) code start (register-start) q.p.size
    widths instruction selected (by intro left right; rw [operation]; rfl)
  simpa only [Nat.add_sub_of_le after] using result

theorem normalized_return (q : Parameters) (positive : 0<q.p) (code : List (Instruction Operation))
    (start register : Nat) (before answer : Environment) (state : Unit) (after : start ≤ register)
    (normalized : SEAClassicBranchLayout.NormalizedAt code start register)
    (returned : (run (runtime q) code start before state).value=some answer) :
    0 ≤ answer register ∧ answer register < q.p := by
  obtain ⟨instruction,selected,operation⟩ := normalized
  have law : ∀ op : Operation, op=.normalize → ∀ left right state value,
      ((runtime q).execute op left right state).value=some value → 0 ≤ value ∧ value < q.p := by
    intro op equal left right state value found
    subst op
    change some (SEAFieldScalarWork.normalize q.csharp q.p left)=some value at found
    cases Option.some.inj found
    exact SEAFieldScalarWork.normalize_canonical q.csharp q.p positive left
  have result := SEAHeightProgramPositions.returned_selected (runtime q) (fun op => op=.normalize)
    (fun value => 0 ≤ value ∧ value < q.p) law code start (register-start) before answer state instruction selected operation returned
  simpa only [Nat.add_sub_of_le after] using result

theorem ready_dj_height (q : Parameters) : readyHeights q (SEAClassicBranchLayout.djRegister q.csharp)=q.p.size :=
  normalized_height q _ 3 _ _ (SEAClassicBranchLayout.dj_before_branch q.csharp).1
    (SEAClassicBranchLayout.dj_normalized q.csharp q.ell q.s)

theorem ready_dj_canonical (q : Parameters) (positive : 0<q.p) (answer : Environment) (state : Unit)
    (returned : (prepare q state).value=some answer) :
    0 ≤ answer (SEAClassicBranchLayout.djRegister q.csharp) ∧ answer (SEAClassicBranchLayout.djRegister q.csharp) < q.p :=
  normalized_return q positive _ 3 _ _ answer state (SEAClassicBranchLayout.dj_before_branch q.csharp).1
    (SEAClassicBranchLayout.dj_normalized q.csharp q.ell q.s) returned

theorem regular_output_height (q : Parameters) (register : Nat) (member : register ∈ SEAClassicBranchLayout.regularOutputs q.csharp) :
    branchHeights q true register=q.p.size :=
  normalized_height q _ _ register _ (SEAClassicBranchLayout.regular_outputs_after_start q.csharp register member)
    (SEAClassicBranchLayout.regular_outputs_normalized q.csharp q.ell q.s register member)

theorem regular_output_canonical (q : Parameters) (positive : 0<q.p) (ready answer : Environment) (state : Unit)
    (returned : (branch q true ready state).value=some answer)
    (register : Nat) (member : register ∈ SEAClassicBranchLayout.regularOutputs q.csharp) :
    0 ≤ answer register ∧ answer register < q.p :=
  normalized_return q positive _ _ register ready answer state (SEAClassicBranchLayout.regular_outputs_after_start q.csharp register member)
    (SEAClassicBranchLayout.regular_outputs_normalized q.csharp q.ell q.s register member) returned

theorem signs_output_height (q : Parameters) (register : Nat) (member : register ∈ SEAClassicBranchLayout.signOutputs q.csharp) :
    signsHeights q register=q.p.size :=
  normalized_height q _ _ register _ (SEAClassicBranchLayout.signs_outputs_after_start q.csharp register member)
    (SEAClassicBranchLayout.signs_outputs_normalized q.csharp q.ell q.s register member)

theorem signs_output_canonical (q : Parameters) (positive : 0<q.p) (ready answer : Environment) (root : Int) (state : Unit)
    (returned : (signs q ready root state).value=some answer)
    (register : Nat) (member : register ∈ SEAClassicBranchLayout.signOutputs q.csharp) :
    0 ≤ answer register ∧ answer register < q.p :=
  normalized_return q positive _ _ register _ answer state (SEAClassicBranchLayout.signs_outputs_after_start q.csharp register member)
    (SEAClassicBranchLayout.signs_outputs_normalized q.csharp q.ell q.s register member) returned

end Cryptopals.SEAClassicBranchFrames
