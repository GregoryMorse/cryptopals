import SEACrtStepWork
import SEAControllerCombinationLengths
import SEAControllerPrimePartition59

set_option autoImplicit false
set_option Elab.async false

/-! The actual Cartesian CRT construction. Inversion is once per input
observation, even after an earlier empty candidate array. Prices use the
original prefix counts, so a later empty array cannot erase earlier work. -/
namespace Cryptopals.SEACrtCombinationWork

open SEAControllerFallback SEAControllerExactCompletion SchoofCrtStepWork
open SEAControllerCombinationList SEAControllerCompositeInverse59

structure Rows where
  values : List Int
  work : Nat

def row (csharp : Bool) (trace : Int) (modulus ell : Nat) (inv : Int) : List Int → Rows
  | [] => ⟨[], 1⟩
  | residue :: rest =>
      let later := row csharp trace modulus ell inv rest
      ⟨(SEACrtStepWork.arithmetic csharp trace modulus ell residue inv).1 :: later.values,
        charge modulus ell + SEACrtStepWork.arithmeticCost csharp trace modulus ell residue inv + later.work + 4⟩

def rows (csharp : Bool) (modulus ell : Nat) (inv : Int) (candidates : List Int) : List Int → Rows
  | [] => ⟨[], 1⟩
  | trace :: rest =>
      let first := row csharp trace modulus ell inv candidates
      let later := rows csharp modulus ell inv candidates rest
      ⟨first.values ++ later.values, first.work + later.work + 2 * first.values.length + 3⟩

def rowBudget (bits count : Nat) : Nat := count * (SEACrtStepWork.arithmeticBudget bits + 4) + 1
def rowsBudget (bits count candidates : Nat) : Nat :=
  count * (rowBudget bits candidates + 2 * candidates + 3) + 1

def candidateBits : List Int → Nat
  | [] => 0
  | value :: rest => max value.natAbs.size (candidateBits rest)

theorem candidate_bits (values : List Int) (value : Int) (member : value ∈ values) :
    value.natAbs.size ≤ candidateBits values := by
  induction values with
  | nil => cases member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst value; exact Nat.le_max_left _ _
      · exact (ih later).trans (Nat.le_max_right _ _)

theorem row_length (csharp : Bool) (trace : Int) (modulus ell : Nat) (inv : Int) (candidates : List Int) :
    (row csharp trace modulus ell inv candidates).values.length = candidates.length := by
  induction candidates with
  | nil => rfl
  | cons residue rest ih => simpa only [row, List.length_cons] using congrArg Nat.succ ih

theorem rows_length (csharp : Bool) (modulus ell : Nat) (inv : Int) (candidates values : List Int) :
    (rows csharp modulus ell inv candidates values).values.length = values.length * candidates.length := by
  induction values with
  | nil => simp [rows]
  | cons trace rest ih =>
      simp only [rows, List.length_append, row_length, ih, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem row_erasure (csharp : Bool) (trace : Int) (modulus ell : Nat) (inv : Int) (candidates : List Int)
    (positive : 0 < modulus) (ellPositive : 0 < ell) :
    (row csharp trace modulus ell inv candidates).values =
      candidates.map (fun residue => SchoofTraceCRT.crtStep trace modulus ell residue inv) := by
  induction candidates with
  | nil => rfl
  | cons residue rest ih =>
      simp only [row, List.map_cons, ih, SEACrtStepWork.arithmetic_value csharp trace modulus ell residue inv positive ellPositive]

theorem rows_erasure (csharp : Bool) (modulus ell : Nat) (inv : Int) (candidates values : List Int)
    (positive : 0 < modulus) (ellPositive : 0 < ell) :
    (rows csharp modulus ell inv candidates values).values = extend modulus ell inv values candidates := by
  induction values with
  | nil => rfl
  | cons trace rest ih =>
      simp only [rows, extend, List.flatMap_cons, row_erasure csharp trace modulus ell inv candidates positive ellPositive] at ih ⊢
      exact congrArg (_ ++ ·) ih

theorem rows_canonical (csharp : Bool) (modulus ell : Nat) (inv : Int) (candidates values : List Int)
    (positive : 0 < modulus) (ellPositive : 0 < ell) :
    ∀ value ∈ (rows csharp modulus ell inv candidates values).values, 0 ≤ value ∧ value < (modulus * ell : Nat) := by
  rw [rows_erasure csharp modulus ell inv candidates values positive ellPositive]
  intro value member
  obtain ⟨trace, _, member⟩ := List.mem_flatMap.mp member
  obtain ⟨residue, _, same⟩ := List.mem_map.mp member
  subst value
  have canonical := SEACrtStepWork.arithmetic_canonical csharp trace modulus ell residue inv positive ellPositive
  simpa only [SEACrtStepWork.arithmetic_value csharp trace modulus ell residue inv positive ellPositive] using canonical

theorem row_complete_cost (csharp : Bool) (trace : Int) (modulus ell : Nat) (inv : Int)
    (candidates : List Int) (bits : Nat) (positive : 0 < modulus) (ellPositive : 0 < ell)
    (traceBits : trace.natAbs.size ≤ bits) (modulusBits : modulus.size ≤ bits)
    (ellBits : ell.size ≤ bits) (inverseBits : inv.natAbs.size ≤ bits)
    (residueBits : ∀ residue ∈ candidates, residue.natAbs.size ≤ bits) :
    (row csharp trace modulus ell inv candidates).work ≤ rowBudget bits candidates.length := by
  induction candidates with
  | nil => simp [row, rowBudget]
  | cons residue rest ih =>
      have first := SEACrtStepWork.arithmetic_complete_cost csharp trace modulus ell residue inv positive ellPositive bits
        traceBits modulusBits ellBits (residueBits residue List.mem_cons_self) inverseBits
      have later := ih (fun residue member => residueBits residue (List.mem_cons_of_mem _ member))
      simp only [row, rowBudget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
      omega

theorem rows_complete_cost (csharp : Bool) (modulus ell : Nat) (inv : Int) (candidates values : List Int)
    (bits : Nat) (positive : 0 < modulus) (ellPositive : 0 < ell)
    (modulusBits : modulus.size ≤ bits) (ellBits : ell.size ≤ bits) (inverseBits : inv.natAbs.size ≤ bits)
    (traceBits : ∀ trace ∈ values, trace.natAbs.size ≤ bits)
    (residueBits : ∀ residue ∈ candidates, residue.natAbs.size ≤ bits) :
    (rows csharp modulus ell inv candidates values).work ≤ rowsBudget bits values.length candidates.length := by
  induction values with
  | nil => simp [rows, rowsBudget]
  | cons trace rest ih =>
      have first := row_complete_cost csharp trace modulus ell inv candidates bits positive ellPositive
        (traceBits trace List.mem_cons_self) modulusBits ellBits inverseBits residueBits
      have later := ih (fun trace member => traceBits trace (List.mem_cons_of_mem _ member))
      simp only [rows, row_length, rowsBudget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
      omega

structure Report where
  result : Option (Nat × List Int)
  work : Nat

def run : List Observation → Bool → Nat → List Int → Report
  | [], _, modulus, values => ⟨some (modulus, values), 1⟩
  | item :: rest, csharp, modulus, values =>
      let checked := SEAFieldInverseWork.compute csharp item.ell.toNat modulus
      match checked.value with
      | none => ⟨none, checked.work + 1⟩
      | some inv =>
          let built := rows csharp modulus item.ell.toNat inv item.candidates values
          let later := run rest csharp (modulus * item.ell.toNat) built.values
          ⟨later.result, checked.work + built.work + charge modulus item.ell.toNat + later.work + 4⟩

def cellBits (bits : Nat) (item : Observation) : Nat := bits + item.ell.toNat.size + candidateBits item.candidates + 2

def budgetFrom : List Observation → Nat → Nat → Nat
  | [], _, _ => 1
  | item :: rest, bits, count =>
      SEAFieldInverseWork.budget item.ell.toNat (cellBits bits item) +
        rowsBudget (cellBits bits item) count item.candidates.length + (2 * cellBits bits item + 1)^2 +
        budgetFrom rest (bits + item.ell.toNat.size) (count * item.candidates.length) + 4

def compute (csharp : Bool) (observations : List Observation) : Report := run observations csharp 1 [0]
def budget (observations : List Observation) : Nat := budgetFrom observations 1 1

theorem run_complete_cost (observations : List Observation) (csharp : Bool) (modulus : Nat) (values : List Int)
    (bits : Nat) (positive : 0 < modulus) (modulusBits : modulus.size ≤ bits)
    (canonical : ∀ value ∈ values, 0 ≤ value ∧ value < modulus) :
    (run observations csharp modulus values).work ≤ budgetFrom observations bits values.length := by
  induction observations generalizing modulus values bits with
  | nil => rfl
  | cons item rest ih =>
      have checked := SEAFieldInverseWork.complete_cost csharp item.ell.toNat (cellBits bits item) modulus
        (by simp only [Int.natAbs_natCast]; unfold cellBits; omega)
      have productFee := charge_bound modulus item.ell.toNat (cellBits bits item)
        (by simp only [Int.natAbs_natCast]; unfold cellBits; omega)
        (by simp only [Int.natAbs_natCast]; unfold cellBits; omega)
      unfold run
      dsimp only
      split
      · dsimp only [budgetFrom]; omega
      · rename_i inv found
        have domain := SEAFieldInverseWork.returned_canonical csharp item.ell.toNat modulus inv found
        have inverseBits := canonical_bits inv item.ell.toNat (cellBits bits item) domain.2 (by unfold cellBits; omega)
        have built := rows_complete_cost csharp modulus item.ell.toNat inv item.candidates values (cellBits bits item)
          positive (by omega) (by unfold cellBits; omega) (by unfold cellBits; omega) inverseBits
          (fun value member => (canonical_bits value modulus bits (canonical value member) modulusBits).trans (by unfold cellBits; omega))
          (fun residue member => (candidate_bits item.candidates residue member).trans (by unfold cellBits; omega))
        have nextBits := product_bits modulus item.ell.toNat bits item.ell.toNat.size modulusBits (Nat.le_refl _)
        have later := ih (modulus * item.ell.toNat) (rows csharp modulus item.ell.toNat inv item.candidates values).values
          (bits + item.ell.toNat.size) (Nat.mul_pos positive (by omega)) nextBits
          (rows_canonical csharp modulus item.ell.toNat inv item.candidates values positive (by omega))
        rw [rows_length] at later
        dsimp only [budgetFrom]
        omega

theorem complete_cost (csharp : Bool) (observations : List Observation) :
    (compute csharp observations).work ≤ budget observations := by
  exact run_complete_cost observations csharp 1 [0] 1 (by omega) (by decide) (by simp)

theorem ready_inverse (csharp : Bool) (modulus ell : Nat) (coprime : modulus.Coprime ell) (large : 1 < ell) :
    (SEAFieldInverseWork.compute csharp ell modulus).value = some (inverse modulus ell) := by
  obtain ⟨inv, found, _⟩ := manual_inverse_nat_coprime ell modulus coprime
  have manual : SchoofIntBridge.manualInverseInt ell (modulus : Int) = some inv :=
    (SchoofCrtInverseWork.inverse_eq_manual_int modulus ell).symm.trans
      ((SchoofCrtInverseWork.inverse_eq_manual_nat modulus ell).trans found)
  simp only [SEAFieldInverseWork.source_refinement, ite_eq_right (by omega : ¬ell ≤ 1), manual,
    inverse, Int.toNat_natCast, found, Option.getD_some]

theorem run_erasure (observations : List Observation) (csharp : Bool) (modulus : Nat) (values : List Int)
    (positive : 0 < modulus) (ready : PrimeReady observations modulus) :
    (run observations csharp modulus values).result =
      some ((combinations inverse observations modulus values).1.toNat, (combinations inverse observations modulus values).2) := by
  induction observations generalizing modulus values with
  | nil => simp [run, combinations]
  | cons item rest ih =>
      obtain ⟨ellPositive, prime, coprime, tail⟩ := ready
      have cast : (item.ell.toNat : Int) = item.ell := Int.toNat_of_nonneg (by omega)
      have checked := ready_inverse csharp modulus item.ell.toNat coprime prime.one_lt
      simp only [run, checked]
      rw [ih (modulus * item.ell.toNat) _ (Nat.mul_pos positive (by omega)) tail]
      rw [rows_erasure csharp modulus item.ell.toNat _ item.candidates values positive (by omega)]
      simp only [combinations, Nat.cast_mul, cast]

theorem source_result (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1) :
    (compute csharp observations).result =
      some ((combinations inverse observations 1 [0]).1.toNat, (combinations inverse observations 1 [0]).2) :=
  run_erasure observations csharp 1 [0] (by omega) ready

theorem source_length (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1)
    (state : Nat × List Int) (returned : (compute csharp observations).result = some state) :
    state.2.length = SEAControllerCombinationLengths.candidateCount observations := by
  rw [source_result csharp observations ready] at returned
  have same := Option.some.inj returned
  rw [← same]
  exact SEAControllerCombinationLengths.source_combinations_length inverse observations

theorem modulus_result (observations : List Observation) (modulus : Nat) (values : List Int)
    (ready : PrimeReady observations modulus) :
    (combinations inverse observations modulus values).1 =
      (modulus * SEAControllerPrimePartition59.product observations : Nat) := by
  induction observations generalizing modulus values with
  | nil => simp [combinations, SEAControllerPrimePartition59.product]
  | cons item rest ih =>
      obtain ⟨ellPositive, _, _, tail⟩ := ready
      have cast : (item.ell.toNat : Int) = item.ell := Int.toNat_of_nonneg (by omega)
      simp only [combinations]
      rw [← cast, ← Nat.cast_mul, ih (modulus * item.ell.toNat) _ tail]
      simp only [SEAControllerPrimePartition59.product, List.map_cons, List.prod_cons, Nat.mul_assoc]

theorem contains_every_compatible (actual : Int) (csharp : Bool) (observations : List Observation)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item) :
    ∃ state, (compute csharp observations).result = some state ∧ ∃ value ∈ state.2, actual % (state.1 : Int) = value := by
  have valid := valid_group_from_ready actual observations 1 (by omega) ready retains
  obtain ⟨value, member, correct⟩ := source_combinations_contain_actual actual inverse observations valid
  have positive := SEAControllerPrimePartition59.ready_product_positive observations 1 ready
  have period : 0 < (combinations inverse observations 1 [0]).1 := by
    have same : (combinations inverse observations 1 [0]).1 =
        (SEAControllerPrimePartition59.product observations : Int) := by
      simpa only [Nat.cast_one, Nat.one_mul] using modulus_result observations 1 [0] ready
    rw [same]
    exact_mod_cast positive
  refine ⟨_, source_result csharp observations ready, value, member, ?_⟩
  simpa only [Int.toNat_of_nonneg (le_of_lt period)] using correct

theorem host_agreement (observations : List Observation) (ready : PrimeReady observations 1) :
    (compute false observations).result = (compute true observations).result := by
  rw [source_result false observations ready, source_result true observations ready]

theorem count_monotone (observations : List Observation) (count : Nat)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    count ≤ observations.foldl (fun count item => count * item.candidates.length) count := by
  induction observations generalizing count with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      have first : count ≤ count * item.candidates.length := by
        simpa only [Nat.mul_one] using Nat.mul_le_mul_left count (nonempty item List.mem_cons_self)
      exact first.trans (ih _ (fun item member => nonempty item (List.mem_cons_of_mem _ member)))

def limitedBudget : List Observation → Nat → Nat → Nat
  | [], _, _ => 1
  | item :: rest, bits, limit =>
      SEAFieldInverseWork.budget item.ell.toNat (cellBits bits item) +
        rowsBudget (cellBits bits item) limit item.candidates.length + (2 * cellBits bits item + 1)^2 +
        limitedBudget rest (bits + item.ell.toNat.size) limit + 4

theorem prefix_budget (observations : List Observation) (bits count limit : Nat)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length)
    (final : observations.foldl (fun count item => count * item.candidates.length) count ≤ limit) :
    budgetFrom observations bits count ≤ limitedBudget observations bits limit := by
  induction observations generalizing bits count with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      have bound := (count_monotone (item :: rest) count nonempty).trans final
      have later := ih (bits + item.ell.toNat.size) (count * item.candidates.length)
        (fun item member => nonempty item (List.mem_cons_of_mem _ member)) final
      have rowBound : rowsBudget (cellBits bits item) count item.candidates.length ≤
          rowsBudget (cellBits bits item) limit item.candidates.length := by
        unfold rowsBudget
        exact Nat.add_le_add_right (Nat.mul_le_mul_right _ bound) 1
      dsimp only [budgetFrom, limitedBudget]
      omega

theorem prechecked_complete_cost (csharp : Bool) (observations : List Observation) (limit : Nat)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length)
    (precheck : SEAControllerCombinationLengths.candidateCount observations ≤ limit) :
    (compute csharp observations).work ≤ limitedBudget observations 1 limit :=
  (complete_cost csharp observations).trans (prefix_budget observations 1 1 limit nonempty precheck)

end Cryptopals.SEACrtCombinationWork
