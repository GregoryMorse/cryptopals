import PaddingSeparationCount
import PaddingCandidateDescent47

set_option autoImplicit false

namespace Cryptopals.PaddingAcceptedSeparation47

open PaddingIntervals PaddingOracleHostRefine PaddingSeparationCount

/-- The canonical multiplier residues accepted by a fixed invertible message. -/
noncomputable def acceptedQueries (message modulus b : Int) : Finset Int := by
  classical
  exact (Finset.Ico 1 modulus).filter
    (fun multiplier => PrefixAccepted (message * multiplier) modulus b)

theorem accepted_queries_card_le_width (message inverse modulus b : Int)
    (positiveB : 0 < b) (wide : 3 * b ≤ modulus)
    (inverseLaw : (message * inverse) % modulus = 1) :
    (acceptedQueries message modulus b).card ≤ b.toNat := by
  classical
  have positiveModulus : 0 < modulus := by omega
  have cancel : ∀ multiplier, 0 ≤ multiplier → multiplier < modulus →
      (inverse * ((message * multiplier) % modulus)) % modulus = multiplier := by
    intro multiplier nonnegative within
    calc
      (inverse * ((message * multiplier) % modulus)) % modulus =
          ((inverse * message) * multiplier) % modulus := by
        simp only [Int.mul_emod, Int.emod_emod, Int.mul_assoc]
      _ = (((message * inverse) % modulus) * multiplier) % modulus := by
        rw [Int.mul_comm inverse message]
        simp only [Int.mul_emod, Int.emod_emod]
      _ = multiplier := by
        rw [inverseLaw]
        simpa only [Int.one_mul] using
          Int.emod_eq_of_lt nonnegative within
  have injection : ∀ first ∈ acceptedQueries message modulus b,
      ∀ second ∈ acceptedQueries message modulus b,
        (message * first) % modulus = (message * second) % modulus →
          first = second := by
    intro first firstMember second secondMember equal
    have firstRange := (Finset.mem_filter.mp firstMember).1
    have secondRange := (Finset.mem_filter.mp secondMember).1
    have firstBounds := Finset.mem_Ico.mp firstRange
    have secondBounds := Finset.mem_Ico.mp secondRange
    have canceled := congrArg (fun residue : Int =>
      (inverse * residue) % modulus) equal
    rw [cancel first (by omega) firstBounds.2,
      cancel second (by omega) secondBounds.2] at canceled
    exact canceled
  have imageCard :
      ((acceptedQueries message modulus b).image
        (fun multiplier => (message * multiplier) % modulus)).card =
          (acceptedQueries message modulus b).card :=
    Finset.card_image_iff.mpr injection
  have imageSubset :
      (acceptedQueries message modulus b).image
        (fun multiplier => (message * multiplier) % modulus) ⊆
          Finset.Ico (2 * b) (3 * b) := by
    intro residue member
    obtain ⟨multiplier, accepted, rfl⟩ := Finset.mem_image.mp member
    exact Finset.mem_Ico.mpr (Finset.mem_filter.mp accepted).2
  have count := Finset.card_le_card imageSubset
  rw [imageCard, Int.card_Ico] at count
  simpa only [show 3 * b - 2 * b = b by omega] using count

theorem separating_query_is_accepted (message rival modulus b multiplier : Int)
    (positiveB : 0 < b)
    (member : multiplier ∈ separatingQueries message rival modulus b) :
    multiplier ∈ acceptedQueries message modulus b := by
  have filtered := List.mem_filter.mp member
  have bounds := (intRange_mem 1 modulus multiplier).mp filtered.1
  have both : PrefixAccepted (message * multiplier) modulus b ∧
      ¬PrefixAccepted (rival * multiplier) modulus b := by
    simpa only [decide_eq_true_eq] using filtered.2
  have truth := both.1
  have strict : multiplier < modulus := by
    by_contra notStrict
    have equal : multiplier = modulus := by omega
    rw [equal] at truth
    unfold PrefixAccepted at truth
    have residue : (message * modulus) % modulus = 0 := by
      simp [Int.mul_comm message modulus]
    rw [residue] at truth
    omega
  exact Finset.mem_filter.mpr ⟨Finset.mem_Ico.mpr ⟨bounds.1, strict⟩, truth⟩

/-- Among honest accepted multipliers, at least one quarter distinguish any
    fixed distinct rival. This is a finite conditional sampling count; the
    interval controller does not sample uniformly from this set. -/
theorem accepted_queries_one_in_four (message rival inverse modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    (acceptedQueries message modulus b).card ≤
      4 * (separatingQueries message rival modulus b).length := by
  have upper := accepted_queries_card_le_width message inverse modulus b
    (by omega) (by omega) inverseLaw
  have lower := uniform_query_separation_count message rival inverse modulus b
    largeB even wide canonicalMessage canonicalRival different inverseLaw
  omega

end Cryptopals.PaddingAcceptedSeparation47
