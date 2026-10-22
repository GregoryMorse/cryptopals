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
open ProbabilityTheory MeasureTheory
open scoped ENNReal

/-- The source samples `random_below(n - 3)` and adds two. -/
def passingSamples (modulus : Nat) : Finset (Fin (modulus - 3)) :=
  Finset.univ.filter (fun sample => witnessPass modulus (2 + sample.val) = true)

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
    hModulus hOdd hRange.1 hRange.2

end Cryptopals.Rsa39WitnessTable
