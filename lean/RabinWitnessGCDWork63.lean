import RabinSource63
import GF128WordMonicGCDWork63
import GF128WordTraceLength63

set_option autoImplicit false

/-! Manual Euclidean and monic-normalization list cells for a cached Rabin
witness. The normalized result is exactly the source `witness` value. -/
namespace Cryptopals.RabinWitnessGCDWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTraceLength63 GF128WordMonicGCDWork63

abbrev Word := GF128Bit.Word

theorem initial_cached_length_le (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (RabinCached63.initial modulus nonempty).cached.length ≤ modulus.length := by
  have remainder := (divideWords_correct [0, 1] modulus nonempty).2
  have trimmed := trimWords_length_le modulus
  change ((divideWords [0, 1] modulus nonempty).2).length ≤ modulus.length
  omega

theorem step_cached_length_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (RabinCached63.step state).cached.length ≤ modulus.length := by
  have reduced := squareModWords_length_lt modulus
    (squareModIter modulus nonempty 127 state.cached) nonempty
  have trimmed := trimWords_length_le modulus
  change (DdfCachedArithmetic63.advanceN modulus nonempty 128 state.cached).length ≤
    modulus.length
  rw [DdfCachedArithmetic63.advanceN]
  change (squareModWords modulus
    (squareModIter modulus nonempty 127 state.cached) nonempty).length ≤
      modulus.length
  omega

def witnessWork {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :=
  monicGcdWithWork modulus
    (addWords (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached)

theorem witness_work_result {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (witnessWork state).result =
      RabinCached63.witness (RabinCached63.step state) := by
  exact monic_gcd_with_work_result modulus
    (addWords (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached)

def witnessCellCap (width : Nat) : Nat :=
  width * (width * (width * width + 2 * width + 1)) + 4 * width

theorem witness_work_cells_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty)
    (width : Nat) (modulusBound : modulus.length ≤ width) :
    (witnessWork state).cells ≤ witnessCellCap width := by
  have nextBound := step_cached_length_le state
  have initialBound := initial_cached_length_le modulus nonempty
  have sumBound := addWords_length_le_max
    (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  have rightBound :
      (addWords (RabinCached63.step state).cached
        (RabinCached63.initial modulus nonempty).cached).length ≤ width := by
    omega
  exact monic_gcd_cells_le modulus
    (addWords (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached)
    width modulusBound rightBound

def gcdCellsRun {modulus : List Word} {nonempty : trimWords modulus ≠ []} :
    Nat → RabinCached63.State modulus nonempty → List Nat → Nat
  | 0, _, _ => 0
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      let current := if next.index ∈ targets then (witnessWork state).cells else 0
      if next.index ∈ targets ∧ RabinCached63.witness next ≠ [1] then current
      else current + gcdCellsRun rounds next targets

theorem gcd_cells_run_le_counted_gcds {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) (width : Nat)
    (modulusBound : modulus.length ≤ width) :
    gcdCellsRun rounds state targets ≤
      (RabinSource63.counted rounds state targets).gcds *
        witnessCellCap width := by
  induction rounds generalizing state with
  | zero => simp [gcdCellsRun, RabinSource63.counted]
  | succ rounds ih =>
      have head := witness_work_cells_le state width modulusBound
      have tail := ih (RabinCached63.step state)
      by_cases member : (RabinCached63.step state).index ∈ targets
      · by_cases unit :
          RabinCached63.witness (RabinCached63.step state) = [1]
        · simp [gcdCellsRun, RabinSource63.counted, member, unit]
          nlinarith
        · have rejected :
            (RabinCached63.step state).index ∈ targets ∧
              RabinCached63.witness (RabinCached63.step state) ≠ [1] :=
            ⟨member, unit⟩
          simpa only [gcdCellsRun, RabinSource63.counted,
            ite_eq_left member, ite_eq_left rejected, Nat.one_mul] using head
      · simp only [gcdCellsRun, RabinSource63.counted]
        simp [member]
        exact tail

end Cryptopals.RabinWitnessGCDWork63
