import FiniteCandidateTargetedReadout

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingTargetPrefixFinite47

open PaddingIntervals Cryptopals.PaddingSeparationCount

def targetValue (b : Int) (index : Fin b.toNat) : Int :=
  2 * b + (index.val : Int)

theorem target_value_bounds (b : Int) (index : Fin b.toNat)
    (positive : 0 ≤ b) :
    2 * b ≤ targetValue b index ∧ targetValue b index < 3 * b := by
  dsimp [targetValue]
  have size : ((b.toNat : Nat) : Int) = b := Int.toNat_of_nonneg positive
  have below := index.isLt
  omega

theorem target_value_injective (b : Int) :
    Function.Injective (targetValue b) := by
  intro first second equal
  apply Fin.ext
  dsimp [targetValue] at equal
  omega

theorem target_value_surjective (b value : Int) (positive : 0 ≤ b)
    (inside : 2 * b ≤ value ∧ value < 3 * b) :
    ∃ index : Fin b.toNat, targetValue b index = value := by
  refine ⟨⟨(value - 2 * b).toNat, by omega⟩, ?_⟩
  dsimp [targetValue]
  omega

noncomputable def rejectingTargets (ratio modulus b : Int) :
    Finset (Fin b.toNat) := by
  classical
  exact Finset.univ.filter (fun index =>
    ¬PrefixAccepted (targetValue b index * ratio) modulus b)

theorem rejecting_targets_card (ratio modulus b : Int) (positive : 0 ≤ b) :
    (rejectingTargets ratio modulus b).card =
      (rejectedValues ratio modulus b).length := by
  classical
  let candidates := rejectingTargets ratio modulus b
  let values := rejectedValues ratio modulus b
  have imageEq : candidates.image (targetValue b) = values.toFinset := by
    ext value
    constructor
    · intro member
      obtain ⟨index, inCandidates, rfl⟩ := Finset.mem_image.mp member
      have bounds := target_value_bounds b index positive
      have rejects := (Finset.mem_filter.mp inCandidates).2
      exact List.mem_toFinset.mpr ((rejected_mem _ ratio modulus b).mpr
        ⟨bounds.1, bounds.2, rejects⟩)
    · intro member
      have rejected := (rejected_mem value ratio modulus b).mp
        (List.mem_toFinset.mp member)
      let index : Fin b.toNat :=
        ⟨(value - 2 * b).toNat, by omega⟩
      have equal : targetValue b index = value := by
        dsimp [targetValue, index]
        omega
      refine Finset.mem_image.mpr ⟨index, ?_, equal⟩
      exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, by
        rw [equal]
        exact rejected.2.2⟩
  have injective : ∀ first ∈ candidates, ∀ second ∈ candidates,
      targetValue b first = targetValue b second → first = second := by
    intro first _ second _ equal
    apply Fin.ext
    dsimp [targetValue] at equal
    omega
  have nodup : values.Nodup := (int_range_nodup _ _).filter _
  calc
    candidates.card = (candidates.image (targetValue b)).card :=
      (Finset.card_image_iff.mpr injective).symm
    _ = values.length := by rw [imageEq, List.toFinset_card_of_nodup nodup]

theorem rejecting_targets_quarter
    (actual candidate candidateInverse modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (actualCanonical : 0 ≤ actual ∧ actual < modulus)
    (candidateCanonical : 0 ≤ candidate ∧ candidate < modulus)
    (different : actual ≠ candidate)
    (inverseLaw : (candidate * candidateInverse) % modulus = 1) :
    b.toNat ≤ 4 * (rejectingTargets
      ((actual * candidateInverse) % modulus) modulus b).card := by
  have count := Cryptopals.FiniteCandidateTargetedReadout.targeted_rejection_quarter
    actual candidate candidateInverse modulus b largeB even wide
    actualCanonical candidateCanonical different inverseLaw
  have equality := rejecting_targets_card
    ((actual * candidateInverse) % modulus) modulus b (by omega)
  have size : ((b.toNat : Nat) : Int) = b := Int.toNat_of_nonneg (by omega)
  omega

end Cryptopals.PaddingTargetPrefixFinite47
