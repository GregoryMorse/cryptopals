import PolynomialCheckedRouteTerminalWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! The checked DDF cost ledger traverses unsorted certified layers while
the source factorization pipeline traverses their stable multiplicity sort.
These sums are invariant under the already proved layer permutation. -/
namespace Cryptopals.PolynomialDdfLayerOrderWork63

open SquareFreeSource63
open PolynomialDdfDivisionCellBudget63
open DdfCachedLoopTrace63
open PolynomialCheckedRouteTerminalWork63
open PolynomialDdfCheckedLayerBudget63
open PolynomialSquareFreeOrderBridge63
open PolynomialDdfDegreeBudget63

abbrev Layer := SquareFreeSource63.Entry

noncomputable def certifiedCharge
    (charge : (entry : Layer) → Good entry → Nat)
    (entry : Layer) : Nat := by
  classical
  exact if h : Good entry then charge entry h else 0

def sumWithGood
    (charge : (entry : Layer) → Good entry → Nat) :
    (entries : List Layer) →
    (∀ entry ∈ entries, Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      charge entry (good entry List.mem_cons_self) +
        sumWithGood charge rest (fun other member =>
          good other (List.mem_cons_of_mem entry member))

theorem sum_with_good_eq_map
    (charge : (entry : Layer) → Good entry → Nat)
    (entries : List Layer)
    (good : ∀ entry ∈ entries, Good entry) :
    sumWithGood charge entries good =
      (entries.map (certifiedCharge charge)).sum := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      have head : certifiedCharge charge entry =
          charge entry (good entry List.mem_cons_self) := by
        classical
        simp only [certifiedCharge, dite_eq_left (good entry List.mem_cons_self)]
      simp only [sumWithGood, List.map_cons, List.sum_cons]
      rw [head, ih later]

theorem sum_with_good_perm
    (charge : (entry : Layer) → Good entry → Nat)
    (left right : List Layer)
    (permutation : left.Perm right)
    (leftGood : ∀ entry ∈ left, Good entry)
    (rightGood : ∀ entry ∈ right, Good entry) :
    sumWithGood charge left leftGood =
      sumWithGood charge right rightGood := by
  rw [sum_with_good_eq_map, sum_with_good_eq_map]
  exact (permutation.map (certifiedCharge charge)).sum_eq

theorem initial_eq_generic (entries : List Layer)
    (good : ∀ entry ∈ entries, Good entry) :
    initialCellSum entries good =
      sumWithGood (fun entry proof => initialDivisionCells entry proof)
        entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [initialCellSum, sumWithGood]
      exact congrArg
        (fun n => initialDivisionCells entry (good entry List.mem_cons_self) + n)
        (ih _)

theorem joint_eq_generic (entries : List Layer)
    (good : ∀ entry ∈ entries, Good entry) :
    jointCellSum entries good =
      sumWithGood (fun entry proof =>
        (loopWithJointCells (stateFor entry proof)).2)
        entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [jointCellSum, sumWithGood]
      exact congrArg
        (fun n => (loopWithJointCells
          (stateFor entry (good entry List.mem_cons_self))).2 + n)
        (ih _)

theorem terminal_eq_generic (entries : List Layer)
    (good : ∀ entry ∈ entries, Good entry) :
    terminalSum entries good =
      sumWithGood (fun entry proof =>
        terminalOutputCells (stateFor entry proof))
        entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [terminalSum, sumWithGood]
      exact congrArg
        (fun n => terminalOutputCells
          (stateFor entry (good entry List.mem_cons_self)) + n)
        (ih _)

theorem initial_source_checked (input : Input) :
    initialCellSum (run input).entries (run_good input) =
      initialCellSum (Layers input) (traced_good input) := by
  rw [initial_eq_generic, initial_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem joint_source_checked (input : Input) :
    jointCellSum (run input).entries (run_good input) =
      jointCellSum (Layers input) (traced_good input) := by
  rw [joint_eq_generic, joint_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem terminal_source_checked (input : Input) :
    terminalSum (run input).entries (run_good input) =
      terminalSum (Layers input) (traced_good input) := by
  rw [terminal_eq_generic, terminal_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem control_eq_generic (entries : List Layer)
    (good : ∀ entry ∈ entries, Good entry) :
    PolynomialDdfControlCellBudget63.controlCellSum entries good =
      sumWithGood (fun entry proof =>
        PolynomialDdfControlCellBudget63.sourceLoopControlCells
          (stateFor entry proof)) entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [PolynomialDdfControlCellBudget63.controlCellSum, sumWithGood]
      exact congrArg
        (fun n => PolynomialDdfControlCellBudget63.sourceLoopControlCells
          (stateFor entry (good entry List.mem_cons_self)) + n)
        (ih _)

theorem control_source_checked (input : Input) :
    PolynomialDdfControlCellBudget63.totalControlCells input =
      PolynomialDdfCheckedCellBudget63.checkedControlCells input := by
  unfold PolynomialDdfControlCellBudget63.totalControlCells
    PolynomialDdfCheckedCellBudget63.checkedControlCells
  rw [control_eq_generic, control_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _
end Cryptopals.PolynomialDdfLayerOrderWork63