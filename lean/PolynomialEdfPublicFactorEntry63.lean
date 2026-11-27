import PolynomialEdfPublicExecutionWork63
import GF128WordFullFactorization

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialEdfPublicFactorEntry63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open GF128WordFrobenius GF128WordFullFactorization
open SquareFreeSource63 PolynomialSquareFreeRootTrace63
open PolynomialEdfPublicExecutionWork63

/-- The certified layers selected by the public monic factorization entry
    point are exactly the layers of the checked root trace. -/
theorem certified_layers_eq_checked (input : Input) :
    (certifiedSquareFreeLayers input.value input.nonempty input.monic).1 =
      PolynomialDdfCheckedLayerBudget63.Layers input := by
  have accepted :=
    (certifiedSquareFreeLayers input.value input.nonempty input.monic).2
  have traced := checked_eq_root_trace_entries input
  exact Option.some.inj (accepted.symm.trans traced)

private theorem certified_layers_good (input : Input) :
    ∀ entry ∈ (certifiedSquareFreeLayers input.value input.nonempty input.monic).1,
      Good entry := by
  rw [certified_layers_eq_checked input]
  exact PolynomialDdfCheckedLayerBudget63.traced_good input

/-- Costed companion to the public `certifiedLayersRun`: it uses the same
    certified layers, DDF initial states and polynomial-degree round budgets. -/
noncomputable def certifiedLayersCoveredWork :
    (layers : List (List SquareFreeSource63.Word × Nat)) →
    ValidLayers layers →
    (∀ entry ∈ layers, Squarefree (denote entry.1)) → Nat
  | [], _, _ => 0
  | layer :: rest, valid, squarefree =>
      let monic := (valid layer (by simp)).1
      let state := ddfInitial layer.1
        (trimWords_nonempty_of_denote_nonzero layer.1 monic.ne_zero)
        monic (squarefree layer (by simp))
      publicRunCoveredWork ((trimWords state.current).length - 1) state +
        certifiedLayersCoveredWork rest
          (by
            intro entry member
            exact valid entry (by simp [member]))
          (by
            intro entry member
            exact squarefree entry (by simp [member]))

theorem certified_work_eq_public_layers (entries : List SquareFreeSource63.Entry)
    (valid : ValidLayers entries)
    (squarefree : ∀ entry ∈ entries, Squarefree (denote entry.1))
    (good : ∀ entry ∈ entries, Good entry) :
    certifiedLayersCoveredWork entries valid squarefree =
      publicLayerRunWork entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have nonempty : trimWords entry.1 ≠ [] :=
        trimWords_nonempty_of_denote_nonzero entry.1 first.1.ne_zero
      have length := canonical_length_eq_degree_add_one entry.1 nonempty
      rw [denote_trimWords, first.2.1] at length
      have fuel : (trimWords entry.1).length - 1 =
          (denote entry.1).natDegree := by
        rw [first.2.1]
        omega
      have tail := ih
        (by
          intro e member
          exact valid e (List.mem_cons_of_mem _ member))
        (by
          intro e member
          exact squarefree e (List.mem_cons_of_mem _ member)) later
      change publicRunCoveredWork ((trimWords entry.1).length - 1)
          (ddfInitial entry.1 _ _ _) + certifiedLayersCoveredWork rest _ _ =
        publicRunCoveredWork (denote entry.1).natDegree
          (PolynomialDdfDegreeBudget63.stateFor entry first).algebra +
          publicLayerRunWork rest later
      rw [fuel, tail]
      rfl

/-- The covered EDF charge for the same certified-layer loop invoked by
    `factorMonicWords`; all source evidence arguments erase at runtime. -/
noncomputable def factorMonicCoveredEdfWork (input : Input) : Nat :=
  let certified := certifiedSquareFreeLayers input.value input.nonempty input.monic
  let quality := squareFreeCheckedCertified_sound input.value input.nonempty input.monic
    certified.1 certified.2
  certifiedLayersCoveredWork certified.1 quality.2.1 quality.2.2

private theorem public_layer_work_congr (left right : List SquareFreeSource63.Entry)
    (same : left = right)
    (leftGood : ∀ entry ∈ left, Good entry)
    (rightGood : ∀ entry ∈ right, Good entry) :
    publicLayerRunWork left leftGood = publicLayerRunWork right rightGood := by
  cases same
  rfl

theorem factor_monic_work_eq_checked (input : Input) :
    factorMonicCoveredEdfWork input = publicCheckedRunWork input := by
  let certified := certifiedSquareFreeLayers input.value input.nonempty input.monic
  let quality := squareFreeCheckedCertified_sound input.value input.nonempty input.monic
    certified.1 certified.2
  have good := certified_layers_good input
  have work := certified_work_eq_public_layers certified.1 quality.2.1
    quality.2.2 good
  have workEq : factorMonicCoveredEdfWork input =
      publicLayerRunWork certified.1 good := work
  have layersEq := public_layer_work_congr certified.1
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (certified_layers_eq_checked input) good
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  exact workEq.trans layersEq

theorem factor_monic_covered_edf_work_le (input : Input) :
    factorMonicCoveredEdfWork input ≤
      2 * PolynomialEDFCoveredTotalWork63.coveredEDFNodeWorkCap
        (denote input.value).natDegree * (denote input.value).natDegree := by
  rw [factor_monic_work_eq_checked]
  exact public_checked_run_work_le input

end Cryptopals.PolynomialEdfPublicFactorEntry63
