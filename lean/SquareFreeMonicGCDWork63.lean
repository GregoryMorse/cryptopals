import SquareFreeGcdPairTrace63
import GF128WordMonicGCDWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeMonicGCDWork63

open GF128WordPolynomial SquareFreeSource63
open SquareFreeGcdCallWork63 SquareFreeGcdPairTrace63
open GF128WordMonicGCDWork63

theorem sum_charge_le (values : List Pair) (charge : Pair → Nat)
    (cap : Nat) (bounded : ∀ pair ∈ values, charge pair ≤ cap) :
    (values.map charge).sum ≤ cap * values.length := by
  induction values with
  | nil => simp
  | cons first rest ih =>
      have head := bounded first (by simp)
      have tailBound : ∀ pair ∈ rest, charge pair ≤ cap := by
        intro pair present
        exact bounded pair (by simp [present])
      have tail := ih tailBound
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      calc
        charge first + (rest.map charge).sum ≤
            cap + cap * rest.length := Nat.add_le_add head tail
        _ = cap * (rest.length + 1) := by ring

/-- Euclidean division cells plus monic-normalization list cells for every
    source-shaped GCD call across all square-free root layers. -/
def totalMonicGcdCells (input : Input) : Nat :=
  ((runPairs input).map fun pair =>
    (monicGcdWithWork pair.1 pair.2).cells).sum

def totalMonicGcdMultiplications (input : Input) : Nat :=
  ((runPairs input).map fun pair =>
    (monicGcdWithWork pair.1 pair.2).fieldMultiplications).sum

def totalMonicGcdInversions (input : Input) : Nat :=
  ((runPairs input).map fun pair =>
    (monicGcdWithWork pair.1 pair.2).fieldInversions).sum

/-- Uniform per-call charge at input polynomial degree `degree`. -/
def monicGcdCellCap (degree : Nat) : Nat :=
  let width := degree + 2
  width * (width * (width * width + 2 * width + 1)) + 4 * width

theorem total_monic_gcd_cells_le (input : Input) :
    totalMonicGcdCells input ≤
      monicGcdCellCap (denote input.value).natDegree *
        (5 * (denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  let cap := width * (width * (width * width + 2 * width + 1)) +
    4 * width
  have allWidth := run_pairs_width input width le_rfl
  have charged : ∀ pair ∈ runPairs input,
      (monicGcdWithWork pair.1 pair.2).cells ≤ cap := by
    intro pair member
    exact monic_gcd_cells_le pair.1 pair.2 width
      (allWidth pair member).1 (allWidth pair member).2
  have count := run_gcd_calls_le_degree input
  calc
    totalMonicGcdCells input ≤ cap * (runPairs input).length := by
      exact sum_charge_le _ _ _ charged
    _ = cap * runGcdCalls input := by rw [run_pairs_length]
    _ ≤ cap * (5 * (denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ count
    _ = _ := rfl

theorem total_monic_gcd_multiplications_le (input : Input) :
    totalMonicGcdMultiplications input ≤
      ((denote input.value).natDegree + 2) *
        (5 * (denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_pairs_width input width le_rfl
  have charged : ∀ pair ∈ runPairs input,
      (monicGcdWithWork pair.1 pair.2).fieldMultiplications ≤ width := by
    intro pair member
    exact monic_gcd_field_multiplications_le pair.1 pair.2 width
      (allWidth pair member).1 (allWidth pair member).2
  have count := run_gcd_calls_le_degree input
  calc
    totalMonicGcdMultiplications input ≤
        width * (runPairs input).length := by
          exact sum_charge_le _ _ _ charged
    _ = width * runGcdCalls input := by rw [run_pairs_length]
    _ ≤ width * (5 * (denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ count

theorem total_monic_gcd_inversions_le (input : Input) :
    totalMonicGcdInversions input ≤
      5 * (denote input.value).natDegree + 1 := by
  have charged : ∀ pair ∈ runPairs input,
      (monicGcdWithWork pair.1 pair.2).fieldInversions ≤ 1 := by
    intro pair _
    exact monic_gcd_field_inversions_le pair.1 pair.2
  have count := run_gcd_calls_le_degree input
  calc
    totalMonicGcdInversions input ≤ (runPairs input).length := by
      simpa [totalMonicGcdInversions] using sum_charge_le _ _ 1 charged
    _ = runGcdCalls input := run_pairs_length input
    _ ≤ 5 * (denote input.value).natDegree + 1 := count

end Cryptopals.SquareFreeMonicGCDWork63
