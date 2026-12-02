import DdfCachedLoopTrace63
import PolynomialCheckedRouteExtendedWork63
import PolynomialDdfCheckedLayerBudget63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Join the executed cached-DDF terminal output charge over the exact
checked square-free layers. This augments, rather than replaces, the
previous extended accounted charge. -/
namespace Cryptopals.PolynomialCheckedRouteTerminalWork63

open GF128WordPolynomial SquareFreeSource63
open PolynomialDdfDegreeBudget63 PolynomialDdfCheckedLayerBudget63
open PolynomialCheckedRouteExtendedWork63 DdfCachedLoopTrace63

abbrev Word := GF128Bit.Word
abbrev Layer := SquareFreeSource63.Entry

def terminalSum :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      terminalOutputCells (stateFor entry (good entry List.mem_cons_self)) +
        terminalSum rest (fun later member =>
          good later (List.mem_cons_of_mem entry member))

theorem terminal_sum_le (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      terminalSum entries good ≤
        roundSum entries good + entries.length * (2 * width + 4) := by
  induction entries with
  | nil =>
    intro good width bound
    simp [terminalSum, roundSum]
  | cons entry rest ih =>
    intro good width bound
    let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
      fun e member => good e (List.mem_cons_of_mem entry member)
    have restBound :
        SquareFreeDegreeBudget63.weight rest + 1 ≤ width := by
      simp only [SquareFreeDegreeBudget63.weight] at bound
      omega
    have headWidth :=
      PolynomialDdfSquareCellBudget63.layer_length_le_weight_add_one
        entry rest (good entry List.mem_cons_self)
    have stateWidth :
        (stateFor entry (good entry List.mem_cons_self)).algebra.current.length ≤
          width := by
      change entry.1.length ≤ width
      omega
    have head :=
      terminal_output_cells_le
        (stateFor entry (good entry List.mem_cons_self))
        width stateWidth
    have tail := ih later width restBound
    simp only [terminalSum, roundSum, List.length_cons]
    calc
      _ ≤ ((DdfCachedLoop63.loop
            (stateFor entry (good entry List.mem_cons_self))).rounds +
              2 * width + 4) +
          (roundSum rest later + rest.length * (2 * width + 4)) :=
        Nat.add_le_add head tail
      _ = _ := by ring

def checkedTerminalCharge (input : SquareFreeSource63.Input) : Nat :=
  terminalSum (Layers input) (traced_good input)

theorem checked_terminal_charge_le_degree
    (input : SquareFreeSource63.Input) :
    checkedTerminalCharge input ≤
      (denote input.value).natDegree +
        (denote input.value).natDegree *
          (2 * ((denote input.value).natDegree + 1) + 4) := by
  let degree := (denote input.value).natDegree
  have weight :
      SquareFreeDegreeBudget63.weight (Layers input) + 1 ≤ degree + 1 := by
    rw [traced_weight_eq_degree input]
  have work := terminal_sum_le (Layers input)
    (traced_good input) (degree + 1) weight
  have rounds := traced_rounds_le_degree input
  have count := SquareFreeDegreeBudget63.length_le_weight
    (Layers input) (traced_good input)
  rw [traced_weight_eq_degree input] at count
  have roundsBound :
      roundSum (Layers input) (traced_good input) ≤ degree := rounds
  have countBound :=
    Nat.mul_le_mul_right (2 * (degree + 1) + 4) count
  change terminalSum (Layers input) (traced_good input) ≤
    degree + degree * (2 * (degree + 1) + 4)
  exact work.trans (Nat.add_le_add roundsBound countBound)

noncomputable def terminalExtendedCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  extendedCharge value nonempty +
    checkedTerminalCharge (PolynomialNormalization63.normalized value nonempty)

def terminalExtendedCap (length degree : Nat) : Nat :=
  extendedCap length degree +
    (degree + degree * (2 * (degree + 1) + 4))

theorem terminal_extended_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree ≤ 4) :
    terminalExtendedCharge value nonempty ≤
      terminalExtendedCap value.length (denote value).natDegree := by
  have base := extended_charge_le value nonempty degreeBound
  have terminal := checked_terminal_charge_le_degree
    (PolynomialNormalization63.normalized value nonempty)
  rw [PolynomialNormalization63.normalized_degree value nonempty] at terminal
  change extendedCharge value nonempty +
    checkedTerminalCharge (PolynomialNormalization63.normalized value nonempty) ≤
      extendedCap value.length (denote value).natDegree +
        ((denote value).natDegree +
          (denote value).natDegree *
            (2 * ((denote value).natDegree + 1) + 4))
  exact Nat.add_le_add base terminal

private theorem terminal_add_cap_four (degree : Nat)
    (small : degree ≤ 4) :
    degree + degree * (2 * (degree + 1) + 4) ≤ 60 := by
  interval_cases degree <;> decide +kernel

theorem terminal_extended_cap_six_four_value :
    terminalExtendedCap 6 4 = 2544555801307804 := by
  unfold terminalExtendedCap
  rw [extended_cap_six_four_value]

theorem chosen_checked_route_terminal
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      PolynomialCertificateOuterWork63.factorManualOuter coefficients =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      terminalExtendedCharge coefficients nonempty ≤
        terminalExtendedCap 6 4 := by
  dsimp only
  obtain ⟨nonempty, result, base⟩ :=
    chosen_checked_route_extended aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes different
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    (GCM63FramedPolynomial.pythonFramed [aad]
      [left₁, left₂, left₃] aadBytes ciphertextBytes)
    (GCM63FramedPolynomial.csharpFramed [aad]
      [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
  have degree := GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
    aad left₁ left₂ left₃ right₁ right₂ right₃ tag
    aadBytes ciphertextBytes
  have terminal := checked_terminal_charge_le_degree
    (PolynomialNormalization63.normalized coefficients nonempty)
  rw [PolynomialNormalization63.normalized_degree coefficients nonempty]
    at terminal
  have terminalCap := terminal.trans (terminal_add_cap_four _ degree)
  refine ⟨nonempty, result, ?_⟩
  change extendedCharge coefficients nonempty +
    checkedTerminalCharge
      (PolynomialNormalization63.normalized coefficients nonempty) ≤
        extendedCap 6 4 + 60
  exact Nat.add_le_add base terminalCap
end Cryptopals.PolynomialCheckedRouteTerminalWork63