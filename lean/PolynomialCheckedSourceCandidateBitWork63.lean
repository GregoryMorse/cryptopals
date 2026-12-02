import EdfWork63
import GF128WordTraceDivisionBitWork63
import GF128WordTraceSchoolbookBitWork63
import GF128WordMonicGCDBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! A complete field-and-list-XOR charge for one trace/GCD candidate test
on the checked source EDF route. The seed-generation cost is separate. -/
namespace Cryptopals.PolynomialCheckedSourceCandidateBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordTrace GF128WordEDF
open GF128WordTraceDivisionBitWork63
open GF128WordTraceSchoolbookBitWork63 GF128WordTraceSchoolbookWork63
open GF128WordMonicGCDBitWork63 GF128WordTraceLength63
open GF128WordDivisionSteps63
open EdfSource63

abbrev Word := GF128Bit.Word
abbrev BitCap := GF128WordDivisionBitWork63.BitCap

def candidateBitCharge (state : EDFBucket) (seed : List Word)
    (steps : Nat) : Nat :=
  (traceModWithDivisionBitWork state.value seed state.nonempty steps).2 +
  (traceModWithSchoolbookBitWork state.value seed state.nonempty steps).bitCharge +
  128 * (traceModWithSchoolbookWork state.value seed state.nonempty steps).coefficientXors +
  (monicGcdWithBitWork state.value
    (traceModWords state.value seed state.nonempty steps)).bitCharge

theorem candidate_instruments_agree (state : EDFBucket) (seed : List Word)
    (steps : Nat) :
    (traceModWithDivisionBitWork state.value seed state.nonempty steps).1 =
      (traceModWithSchoolbookBitWork state.value seed state.nonempty steps).accumulator ∧
    (monicGcdWithBitWork state.value
      (traceModWords state.value seed state.nonempty steps)).result =
      monicGcdWords state.value
        (traceModWords state.value seed state.nonempty steps) := by
  constructor
  · rw [trace_mod_division_bit_result, trace_mod_bit_result]
  · exact monic_gcd_bit_result _ _

def degreeFourCandidateCap : Nat :=
  5 * ((5 + 514) * BitCap) +
    512 * ((2 * 5) * ((5 + 514) * BitCap)) +
    512 * (5 * 5) * (770 * 128) +
    128 * (512 * (5 * 5)) +
    (5 * (5 * ((5 + 514) * BitCap)) + (5 + 256) * BitCap)

theorem degree_four_candidate_cap_value :
    degreeFourCandidateCap = 264725026560 := by
  decide +kernel

theorem candidate_bit_charge_le_degree_four (state : EDFBucket)
    (seed : List Word) (steps : Nat)
    (width : state.value.length ≤ 5) (seedWidth : seed.length ≤ 5)
    (stepsBound : steps ≤ 512) :
    candidateBitCharge state seed steps ≤ degreeFourCandidateCap := by
  have division := trace_mod_division_bit_charge_le
    state.value seed state.nonempty steps
  have divisionCap :
      (traceModWithDivisionBitWork state.value seed state.nonempty steps).2 ≤
        5 * ((5 + 514) * BitCap) +
          512 * ((2 * 5) * ((5 + 514) * BitCap)) := by
    apply division.trans
    gcongr
  have schoolbook := trace_mod_bit_charge_le_modulus
    state.value seed state.nonempty steps
  have schoolbookCap :
      (traceModWithSchoolbookBitWork state.value seed state.nonempty steps).bitCharge ≤
        512 * (5 * 5) * (770 * 128) := by
    apply schoolbook.trans
    gcongr
  have xorCount := (trace_mod_schoolbook_bounds
    state.value seed state.nonempty steps).2.2
  have xorCap :
      128 * (traceModWithSchoolbookWork state.value seed
        state.nonempty steps).coefficientXors ≤ 128 * (512 * (5 * 5)) := by
    apply (Nat.mul_le_mul_left 128 xorCount).trans
    gcongr
  have traceWidth :
      (traceModWords state.value seed state.nonempty steps).length ≤ 5 := by
    have short := traceModWords_length_lt
      state.value seed state.nonempty steps
    have trimBound := trim_words_length_le state.value
    omega
  have gcdCap := monic_gcd_bit_charge_le_width state.value
    (traceModWords state.value seed state.nonempty steps) 5 width traceWidth
  unfold candidateBitCharge degreeFourCandidateCap
  exact Nat.add_le_add
    (Nat.add_le_add (Nat.add_le_add divisionCap schoolbookCap) xorCap) gcdCap

theorem fallback_candidate_bit_charge_le_degree_four (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (degreeBound : (denote state.value).natDegree ≤ 4)
    (inScan : power < size state) :
    candidateBitCharge state (basisMonomialWords power bit)
      (128 * state.degree) ≤ degreeFourCandidateCap := by
  have canonicalLength := canonical_length_eq_degree_add_one
    state.value state.nonempty
  rw [state.canonical] at canonicalLength
  have width : state.value.length ≤ 5 := by omega
  have seedLength : (basisMonomialWords power bit).length = power + 1 := by
    simp [basisMonomialWords_eq_replicate]
  have seedWidth : (basisMonomialWords power bit).length ≤ 5 := by
    rw [seedLength, size_eq_degree] at *
    omega
  have degreeLe := (dimensions_pass state).2.1
  have stepsBound : 128 * state.degree ≤ 512 := by omega
  exact candidate_bit_charge_le_degree_four state
    (basisMonomialWords power bit) (128 * state.degree)
    width seedWidth stepsBound

theorem fallback_candidate_bit_charge_numeric (state : EDFBucket)
    (power : Nat) (bit : Fin 128)
    (degreeBound : (denote state.value).natDegree ≤ 4)
    (inScan : power < size state) :
    candidateBitCharge state (basisMonomialWords power bit)
      (128 * state.degree) ≤ 264725026560 := by
  simpa only [degree_four_candidate_cap_value] using
    fallback_candidate_bit_charge_le_degree_four state power bit degreeBound inScan

def chargedFirst {α : Type*} (test : α → Bool) (charge : α → Nat) :
    List α → Nat × Nat × Option α
  | [] => (0, 0, none)
  | item :: rest =>
      if test item then (1, charge item, some item)
      else
        let tail := chargedFirst test charge rest
        (tail.1 + 1, charge item + tail.2.1, tail.2.2)

theorem charged_first_refines {α : Type*} (test : α → Bool)
    (charge : α → Nat) (items : List α) :
    (chargedFirst test charge items).1 = (EdfWork63.countedFirst test items).1 ∧
    (chargedFirst test charge items).2.2 =
      (EdfWork63.countedFirst test items).2 := by
  induction items with
  | nil => simp [chargedFirst, EdfWork63.countedFirst]
  | cons item rest ih =>
      cases answer : test item with
      | true => simp [chargedFirst, EdfWork63.countedFirst, answer]
      | false => simp [chargedFirst, EdfWork63.countedFirst, answer, ih]

theorem charged_first_charge_le {α : Type*} (test : α → Bool)
    (charge : α → Nat) (items : List α) (cap : Nat)
    (localBound : ∀ item ∈ items, charge item ≤ cap) :
    (chargedFirst test charge items).2.1 ≤
      (chargedFirst test charge items).1 * cap := by
  induction items with
  | nil => simp [chargedFirst]
  | cons item rest ih =>
      have head : charge item ≤ cap := localBound item List.mem_cons_self
      have tail := ih (fun other member =>
        localBound other (List.mem_cons_of_mem item member))
      cases answer : test item with
      | true => simpa [chargedFirst, answer] using head
      | false =>
          simp only [chargedFirst, answer]
          calc
            charge item + (chargedFirst test charge rest).2.1 ≤
                cap + (chargedFirst test charge rest).1 * cap :=
              Nat.add_le_add head tail
            _ = ((chargedFirst test charge rest).1 + 1) * cap := by ring

theorem scan_order_power_lt (size : Nat) (pair : Nat × Fin 128)
    (member : pair ∈ scanOrder size) : pair.1 < size := by
  simp only [scanOrder, List.mem_flatMap] at member
  obtain ⟨power, inPowers, inBits⟩ := member
  have powerBound : power < size :=
    List.mem_range.mp (List.mem_filter.mp inPowers).1
  obtain ⟨bit, _, same⟩ := List.mem_map.mp inBits
  cases same
  exact powerBound

def fallbackCandidateCharge (state : EDFBucket) : Nat :=
  (chargedFirst (EdfWork63.fallbackTest state)
    (fun pair => candidateBitCharge state
      (basisMonomialWords pair.1 pair.2) (128 * state.degree))
    (scanOrder (size state))).2.1

theorem fallback_candidate_charge_le_degree_four (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    fallbackCandidateCharge state ≤ 384 * degreeFourCandidateCap := by
  let cost := fun pair : Nat × Fin 128 => candidateBitCharge state
    (basisMonomialWords pair.1 pair.2) (128 * state.degree)
  have localBound : ∀ pair ∈ scanOrder (size state),
      cost pair ≤ degreeFourCandidateCap := by
    intro pair member
    exact fallback_candidate_bit_charge_le_degree_four
      state pair.1 pair.2 degreeBound
      (scan_order_power_lt (size state) pair member)
  have counted := charged_first_charge_le
    (EdfWork63.fallbackTest state) cost
    (scanOrder (size state)) degreeFourCandidateCap localBound
  have same := (charged_first_refines
    (EdfWork63.fallbackTest state) cost
    (scanOrder (size state))).1
  have tests := EdfWork63.fallback_work_bound state
  have degreeScale :
      128 * ((denote state.value).natDegree - 1) ≤ 384 := by omega
  dsimp only [fallbackCandidateCharge, cost]
  rw [same] at counted
  change _ ≤ (EdfWork63.countedFallback state).1 * degreeFourCandidateCap at counted
  exact counted.trans ((Nat.mul_le_mul_right degreeFourCandidateCap tests).trans
    (Nat.mul_le_mul_right degreeFourCandidateCap degreeScale))

theorem fallback_candidate_charge_numeric (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    fallbackCandidateCharge state ≤ 101654410199040 := by
  have bound := fallback_candidate_charge_le_degree_four state degreeBound
  simpa only [degree_four_candidate_cap_value] using bound

end Cryptopals.PolynomialCheckedSourceCandidateBitWork63
