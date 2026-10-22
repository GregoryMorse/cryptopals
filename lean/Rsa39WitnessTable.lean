import Rsa39MillerRabinSource
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Probability.UniformOn
import Mathlib.Probability.HasLaw

/-!
Challenge 39: exact finite counting for the 80 Miller–Rabin witness draws.
The remaining number-theoretic obligation is a bound on the count of
strong-liar bases for each odd composite candidate. It is stated as an
explicit premise rather than silently attributed to the source algorithm.
-/

namespace Cryptopals.Rsa39WitnessTable

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.ModularArithmetic
open ProbabilityTheory MeasureTheory
open scoped ENNReal

/-- The source samples `random_below(n - 3)` and adds two. -/
def passingSamples (modulus : Nat) : Finset (Fin (modulus - 3)) :=
  Finset.univ.filter (fun sample => witnessPass modulus (2 + sample.val) = true)

/-- Rabin's usual base range is `1 ≤ a ≤ n-1`. The host instead samples
`2 ≤ a ≤ n-2`; the exact conversion is proved below. -/
def fullPassingSamples (modulus : Nat) : Finset (Fin (modulus - 1)) :=
  Finset.univ.filter (fun sample => witnessPass modulus (1 + sample.val) = true)

def embedSample (modulus : Nat) (sample : Fin (modulus - 3)) :
    Fin (modulus - 1) :=
  ⟨sample.val + 1, by omega⟩

theorem embedSample_injective (modulus : Nat) :
    Function.Injective (embedSample modulus) := by
  intro a b h
  apply Fin.ext
  exact Nat.add_right_cancel (Fin.mk.inj h)

theorem witnessPass_one (modulus : Nat) (hModulus : 3 ≤ modulus) :
    witnessPass modulus 1 = true := by
  have hOne : 1 % modulus = 1 := Nat.mod_eq_of_lt (by omega)
  have hPower : powMod 1 (splitTwos (modulus - 1)).1 modulus = 1 := by
    rw [powMod_eq, one_pow, hOne]
  simp [witnessPass, hOne, hPower]

/-- The usual `1..n-1` strong-liar quarter theorem suffices for the
source's narrower `2..n-2` sampling interval. Removing the base `1`,
which always passes, offsets the smaller denominator. -/
theorem source_quarter_of_full_quarter (modulus : Nat)
    (hModulus : 3 ≤ modulus)
    (hFull : 4 * (fullPassingSamples modulus).card ≤ modulus - 1) :
    4 * (passingSamples modulus).card ≤ modulus - 3 := by
  let one : Fin (modulus - 1) := ⟨0, by omega⟩
  let interior := (passingSamples modulus).image (embedSample modulus)
  have hOneMember : one ∈ fullPassingSamples modulus := by
    simp [one, fullPassingSamples, witnessPass_one modulus hModulus]
  have hOneOutside : one ∉ interior := by
    intro h
    obtain ⟨sample, _, hImage⟩ := Finset.mem_image.mp h
    have hValue := Fin.mk.inj hImage
    change sample.val + 1 = 0 at hValue
    omega
  have hInterior : interior ⊆ fullPassingSamples modulus := by
    intro base h
    obtain ⟨sample, hPass, hImage⟩ := Finset.mem_image.mp h
    subst base
    simp only [fullPassingSamples, Finset.mem_filter,
      Finset.mem_univ, true_and]
    simpa only [embedSample, passingSamples, Finset.mem_filter,
      Finset.mem_univ, true_and, Nat.add_assoc, Nat.add_comm,
      Nat.add_left_comm] using hPass
  have hSubset : insert one interior ⊆ fullPassingSamples modulus := by
    intro base h
    rcases Finset.mem_insert.mp h with hOne | hInner
    · exact hOne ▸ hOneMember
    · exact hInterior hInner
  have hImageCard : interior.card = (passingSamples modulus).card := by
    exact Finset.card_image_iff.mpr
      (embedSample_injective modulus).injOn
  have hCount := Finset.card_le_card hSubset
  rw [Finset.card_insert_of_notMem hOneOutside, hImageCard] at hCount
  omega

def passingTable (modulus rounds : Nat) :
    Finset (Fin rounds → Fin (modulus - 3)) :=
  Fintype.piFinset (fun _ => passingSamples modulus)

theorem passingTable_iff (modulus rounds : Nat)
    (draws : Fin rounds → Fin (modulus - 3)) :
    draws ∈ passingTable modulus rounds ↔
      ∀ slot, witnessPass modulus (2 + (draws slot).val) = true := by
  simp [passingTable, passingSamples]

theorem passingTable_card (modulus rounds : Nat) :
    (passingTable modulus rounds).card =
      (passingSamples modulus).card ^ rounds := by
  simp only [passingTable, Fintype.card_piFinset_const]

/-- A strong-liar quarter bound for the source's exact sampled interval
gives the entire 80-witness batch the advertised finite `4^-80` ratio.
This counts every possible uniform witness table, including source tables
where an earlier failed witness stops evaluation. -/
theorem eighty_witness_count (modulus : Nat)
    (hQuarter : 4 * (passingSamples modulus).card ≤ modulus - 3) :
    4^80 * (passingTable modulus 80).card ≤
      Fintype.card (Fin 80 → Fin (modulus - 3)) := by
  rw [passingTable_card, Fintype.card_pi_const, Fintype.card_fin]
  simpa only [mul_pow] using Nat.pow_le_pow_left hQuarter 80

/-- The finite table count becomes a probability bound for eighty
independent uniform accepted witness samples. The actual OS-byte/sampler
coupling remains the separate adaptive source obligation. -/
theorem uniform_eighty_witness_bound (modulus : Nat)
    (hRange : 0 < modulus - 3)
    (hQuarter : 4 * (passingSamples modulus).card ≤ modulus - 3)
    [MeasurableSpace (Fin 80 → Fin (modulus - 3))]
    [MeasurableSingletonClass (Fin 80 → Fin (modulus - 3))] :
    (uniformOn (Set.univ : Set (Fin 80 → Fin (modulus - 3)))).real
      (passingTable modulus 80 : Set _) ≤ (1 : ℝ) / 4^80 := by
  have hUniform := uniformOn_apply_finset
    (s := (Finset.univ : Finset (Fin 80 → Fin (modulus - 3))))
    (t := passingTable modulus 80)
  simp only [Finset.univ_inter, Finset.card_univ] at hUniform
  have hUniform' :
      uniformOn (Set.univ : Set (Fin 80 → Fin (modulus - 3)))
        (passingTable modulus 80 : Set _) =
          ((passingTable modulus 80).card : ENNReal) /
            Fintype.card (Fin 80 → Fin (modulus - 3)) := by
    simpa using hUniform
  rw [measureReal_def, hUniform']
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  have hCount : (4 : ℝ)^80 *
      ((passingTable modulus 80).card : ℝ) ≤
        (Fintype.card (Fin 80 → Fin (modulus - 3)) : ℝ) := by
    exact_mod_cast eighty_witness_count modulus hQuarter
  have hTotalPos : (0 : ℝ) <
      (Fintype.card (Fin 80 → Fin (modulus - 3)) : ℝ) := by
    rw [Fintype.card_pi_const, Fintype.card_fin]
    positivity
  apply (div_le_iff₀ hTotalPos).mpr
  calc
    ((passingTable modulus 80).card : ℝ) ≤
        (Fintype.card (Fin 80 → Fin (modulus - 3)) : ℝ) / 4^80 :=
      (le_div_iff₀ (by positivity : (0 : ℝ) < 4^80)).mpr
        (by simpa [mul_comm] using hCount)
    _ = 1 / 4^80 *
        (Fintype.card (Fin 80 → Fin (modulus - 3)) : ℝ) := by ring

theorem source_eighty_witness_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (modulus : Nat)
    (hRange : 0 < modulus - 3)
    (hQuarter : 4 * (passingSamples modulus).card ≤ modulus - 3)
    [MeasurableSpace (Fin 80 → Fin (modulus - 3))]
    [MeasurableSingletonClass (Fin 80 → Fin (modulus - 3))]
    (draws : Ω → Fin 80 → Fin (modulus - 3))
    (hLaw : HasLaw draws
      (uniformOn (Set.univ : Set (Fin 80 → Fin (modulus - 3)))) P) :
    P.real {ω | ∀ slot,
      witnessPass modulus (2 + (draws ω slot).val) = true} ≤
      (1 : ℝ) / 4^80 := by
  have hEvent :
      {ω | ∀ slot,
        witnessPass modulus (2 + (draws ω slot).val) = true} =
        {ω | draws ω ∈ passingTable modulus 80} := by
    ext ω
    exact (passingTable_iff modulus 80 (draws ω)).symm
  rw [hEvent]
  have hMeas : MeasurableSet
      (passingTable modulus 80 : Set (Fin 80 → Fin (modulus - 3))) :=
    (Set.toFinite _).measurableSet
  have hTransfer :
      P {ω | draws ω ∈ passingTable modulus 80} =
        uniformOn (Set.univ : Set (Fin 80 → Fin (modulus - 3)))
          (passingTable modulus 80 : Set _) := by
    exact hLaw.measure_eq
      (p := fun table => table ∈ passingTable modulus 80) hMeas
  rw [measureReal_def, hTransfer]
  exact uniform_eighty_witness_bound modulus hRange hQuarter

theorem passingSamples_iff_strongPass (modulus : Nat)
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (sample : Fin (modulus - 3)) :
    sample ∈ passingSamples modulus ↔
      strongPass modulus (2 + sample.val) := by
  have hRange := sampled_basis_range modulus sample.val sample.isLt
  simp only [passingSamples, Finset.mem_filter, Finset.mem_univ, true_and]
  exact witnessPass_iff_strongPass modulus (2 + sample.val)
    hModulus hOdd (by omega) (by omega)

theorem fullPassingSamples_iff_strongPass (modulus : Nat)
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (sample : Fin (modulus - 1)) :
    sample ∈ fullPassingSamples modulus ↔
      strongPass modulus (1 + sample.val) := by
  simp only [fullPassingSamples, Finset.mem_filter,
    Finset.mem_univ, true_and]
  exact witnessPass_iff_strongPass modulus (1 + sample.val)
    hModulus hOdd (by omega) (by omega)

/-- The canonical strong-liar set on Rabin's full nonzero base range.
Its quarter bound is a published number-theoretic result, kept as an
explicit premise until formalized from group arithmetic in this repository. -/
noncomputable def strongLiars (modulus : Nat) :
    Finset (Fin (modulus - 1)) := by
  classical
  exact Finset.univ.filter
    (fun sample => strongPass modulus (1 + sample.val))

theorem fullPassing_eq_strongLiars (modulus : Nat)
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    fullPassingSamples modulus = strongLiars modulus := by
  classical
  ext sample
  simpa only [strongLiars, Finset.mem_filter,
    Finset.mem_univ, true_and] using
    fullPassingSamples_iff_strongPass modulus hModulus hOdd sample

theorem source_quarter_of_rabin (modulus : Nat)
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hRabin : 4 * (strongLiars modulus).card ≤ modulus - 1) :
    4 * (passingSamples modulus).card ≤ modulus - 3 := by
  rw [← fullPassing_eq_strongLiars modulus hModulus hOdd] at hRabin
  exact source_quarter_of_full_quarter modulus hModulus hRabin

theorem uniform_eighty_witness_bound_of_rabin (modulus : Nat)
    (hModulus : 5 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hRabin : 4 * (strongLiars modulus).card ≤ modulus - 1)
    [MeasurableSpace (Fin 80 → Fin (modulus - 3))]
    [MeasurableSingletonClass (Fin 80 → Fin (modulus - 3))] :
    (uniformOn (Set.univ : Set (Fin 80 → Fin (modulus - 3)))).real
      (passingTable modulus 80 : Set _) ≤ (1 : ℝ) / 4^80 := by
  exact uniform_eighty_witness_bound modulus (by omega)
    (source_quarter_of_rabin modulus (by omega) hOdd hRabin)

end Cryptopals.Rsa39WitnessTable
