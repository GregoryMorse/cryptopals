import RC4ReferenceJointBudget
import RC4Likelihood

/-! A concrete obstruction to an unconditional RC4 recovery theorem from
    normalization alone. This is a countermodel for a generic byte law;
    it does not assert that the actual RC4 law is flat. -/
namespace Cryptopals.RC4ReferenceIdentifiability

open Cryptopals.RC4AffinityJoint

abbrev Byte := Fin 256

noncomputable def flatLaw : Byte → ℝ := fun _ => 1 / 256

theorem flat_law_normalized :
    (∑ value : Byte, flatLaw value) = 1 := by
  norm_num [flatLaw]

theorem flat_law_nonnegative (value : Byte) :
    0 ≤ flatLaw value := by
  norm_num [flatLaw]

theorem flat_law_affinity_one (delta : Byte) :
    RC4Affinity.affinity flatLaw delta = 1 := by
  exact RC4Affinity.affinity_eq_one_of_invariant
    flatLaw flat_law_nonnegative flat_law_normalized delta
    (by intro value; rfl)

theorem flat_ciphertext_law_independent_of_plaintext
    {n : Nat} (ciphertext : Fin n → Byte)
    (first second : Byte) :
    RC4Affinity.sampleWeight flatLaw
      (fun index => ciphertext index ^^^ first) =
    RC4Affinity.sampleWeight flatLaw
      (fun index => ciphertext index ^^^ second) := by
  simp [RC4Affinity.sampleWeight, flatLaw]

/-- For a flat keystream-byte law, no fixed-sample decision rule can
    recover both distinct plaintext bytes with success probability above
    one half. This proves that normalization and independent sampling
    alone cannot imply the requested reliability target. -/
theorem flat_law_two_plaintexts_not_both_reliable
    (n : Nat) (guess : (Fin n → Byte) → Byte)
    (first second : Byte) (different : first ≠ second) :
    eventMass (fun ciphertext : Fin n → Byte =>
        RC4Affinity.sampleWeight flatLaw ciphertext)
      (fun ciphertext => guess ciphertext = first) ≤ 1 / 2 ∨
    eventMass (fun ciphertext : Fin n → Byte =>
        RC4Affinity.sampleWeight flatLaw ciphertext)
      (fun ciphertext => guess ciphertext = second) ≤ 1 / 2 := by
  classical
  let mass : (Fin n → Byte) → ℝ :=
    RC4Affinity.sampleWeight flatLaw
  have nonnegative (ciphertext : Fin n → Byte) :
      0 ≤ mass ciphertext := by
    dsimp [mass, RC4Affinity.sampleWeight, flatLaw]
    positivity
  have total : (∑ ciphertext : Fin n → Byte, mass ciphertext) = 1 :=
    RC4Affinity.sample_weights_sum_one flatLaw flat_law_normalized n
  have disjoint_bound :
      eventMass mass (fun ciphertext => guess ciphertext = first) +
        eventMass mass (fun ciphertext => guess ciphertext = second) ≤ 1 := by
    calc
      _ = ∑ ciphertext : Fin n → Byte,
          ((if guess ciphertext = first then mass ciphertext else 0) +
            (if guess ciphertext = second then mass ciphertext else 0)) := by
              unfold eventMass
              rw [Finset.sum_add_distrib]
              congr 1
              · apply Finset.sum_congr rfl
                intro ciphertext _
                by_cases h : guess ciphertext = first <;> simp [h]
              · apply Finset.sum_congr rfl
                intro ciphertext _
                by_cases h : guess ciphertext = second <;> simp [h]
      _ ≤ ∑ ciphertext : Fin n → Byte, mass ciphertext := by
        apply Finset.sum_le_sum
        intro ciphertext _
        by_cases hfirst : guess ciphertext = first
        · have hsecond : guess ciphertext ≠ second := by
            intro equal
            exact different (hfirst.symm.trans equal)
          simp [hfirst, different]
        · by_cases hsecond : guess ciphertext = second
          · simp [hsecond, Ne.symm different]
          · simp [hfirst, hsecond, nonnegative ciphertext]
      _ = 1 := total
  by_contra both
  push Not at both
  rcases both with ⟨first_large, second_large⟩
  linarith

end Cryptopals.RC4ReferenceIdentifiability
