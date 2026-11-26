import GF128WordAddWork63
import GF128WordGCDXorWork63
import RabinWitnessGCDWork63

set_option autoImplicit false

/-! The Rabin witness's source-shaped input addition and Euclidean
coefficient XORs. Each XOR is a 128-bit word operation. -/
namespace Cryptopals.RabinWitnessXorWork63

open GF128WordPolynomial GF128WordGCD GF128WordTraceLength63
open GF128WordAddWork63 GF128WordGCDXorWork63
open RabinWitnessGCDWork63

abbrev Word := GF128Bit.Word

structure WitnessXorWork where
  result : List Word
  inputCells : Nat
  coefficientXors : Nat

def witnessXorWork {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) : WitnessXorWork :=
  let added := addWordsWithWork (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  let gcd := gcdWordsWithXors modulus added.result
  ⟨monicWords gcd.1, added.cells, added.xors + gcd.2⟩

theorem witness_xor_work_result {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (witnessXorWork state).result =
      RabinCached63.witness (RabinCached63.step state) := by
  simp only [witnessXorWork, add_words_work_result,
    gcd_words_with_xors_result, RabinCached63.witness, monicGcdWords]

theorem witness_added_length_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (addWordsWithWork (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached).result.length ≤
        modulus.length := by
  rw [add_words_work_result]
  have length := addWords_length_le_max
    (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  have next := step_cached_length_le state
  have first := initial_cached_length_le modulus nonempty
  omega

theorem witness_input_cells_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty)
    (width : Nat) (modulusBound : modulus.length ≤ width) :
    (witnessXorWork state).inputCells ≤ 2 * width := by
  have head := add_words_cells_le_right
    (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  have initialBound := initial_cached_length_le modulus nonempty
  unfold witnessXorWork
  dsimp only []
  omega

def witnessXorCap (width : Nat) : Nat :=
  width + width * divisionXorCap width

theorem division_xor_cap_mono (left right : Nat) (bound : left ≤ right) :
    divisionXorCap left ≤ divisionXorCap right := by
  unfold divisionXorCap
  gcongr

theorem witness_xor_calls_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty)
    (width : Nat) (modulusBound : modulus.length ≤ width) :
    (witnessXorWork state).coefficientXors ≤ witnessXorCap width := by
  let added := addWordsWithWork (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  have initialBound := initial_cached_length_le modulus nonempty
  have inputXors := add_words_xors_le_right
    (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  have inputLe : added.xors ≤ width := by
    dsimp only [added]
    omega
  have addedLength := witness_added_length_le state
  have addedBound : added.result.length ≤ width :=
    addedLength.trans modulusBound
  have gcdCalls := gcd_words_with_xors_le modulus added.result
  have maxBound : max modulus.length added.result.length ≤ width :=
    max_le modulusBound addedBound
  have capBound := division_xor_cap_mono _ _ maxBound
  have gcdBound : (gcdWordsWithXors modulus added.result).2 ≤
      width * divisionXorCap width :=
    gcdCalls.trans (Nat.mul_le_mul addedBound capBound)
  change added.xors + (gcdWordsWithXors modulus added.result).2 ≤
    width + width * divisionXorCap width
  omega

def selectedWork {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (charge : RabinCached63.State modulus nonempty → Nat) :
    Nat → RabinCached63.State modulus nonempty → List Nat → Nat
  | 0, _, _ => 0
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      let current := if next.index ∈ targets then charge state else 0
      if next.index ∈ targets ∧ RabinCached63.witness next ≠ [1] then current
      else current + selectedWork charge rounds next targets

theorem selected_work_le_counted_gcds {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (charge : RabinCached63.State modulus nonempty → Nat)
    (cap : Nat) (chargeBound : ∀ state, charge state ≤ cap)
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) :
    selectedWork charge rounds state targets ≤
      (RabinSource63.counted rounds state targets).gcds * cap := by
  induction rounds generalizing state with
  | zero => simp [selectedWork, RabinSource63.counted]
  | succ rounds ih =>
      have head := chargeBound state
      have tail := ih (RabinCached63.step state)
      by_cases member : (RabinCached63.step state).index ∈ targets
      · by_cases unit :
          RabinCached63.witness (RabinCached63.step state) = [1]
        · simp [selectedWork, RabinSource63.counted, member, unit]
          nlinarith
        · have rejected :
            (RabinCached63.step state).index ∈ targets ∧
              RabinCached63.witness (RabinCached63.step state) ≠ [1] :=
            ⟨member, unit⟩
          simpa only [selectedWork, RabinSource63.counted,
            ite_eq_left member, ite_eq_left rejected, Nat.one_mul] using head
      · simp only [selectedWork, RabinSource63.counted]
        simp [member]
        exact tail

def inputCellsRun {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) : Nat :=
  selectedWork (fun state => (witnessXorWork state).inputCells)
    rounds state targets

def xorCallsRun {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) : Nat :=
  selectedWork (fun state => (witnessXorWork state).coefficientXors)
    rounds state targets

theorem input_cells_run_le_counted {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) (width : Nat)
    (modulusBound : modulus.length ≤ width) :
    inputCellsRun rounds state targets ≤
      (RabinSource63.counted rounds state targets).gcds * (2 * width) := by
  exact selected_work_le_counted_gcds
    (fun state => (witnessXorWork state).inputCells)
    (2 * width) (fun state => witness_input_cells_le state width modulusBound)
    rounds state targets

theorem xor_calls_run_le_counted {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) (width : Nat)
    (modulusBound : modulus.length ≤ width) :
    xorCallsRun rounds state targets ≤
      (RabinSource63.counted rounds state targets).gcds *
        witnessXorCap width := by
  exact selected_work_le_counted_gcds
    (fun state => (witnessXorWork state).coefficientXors)
    (witnessXorCap width)
    (fun state => witness_xor_calls_le state width modulusBound)
    rounds state targets

end Cryptopals.RabinWitnessXorWork63
