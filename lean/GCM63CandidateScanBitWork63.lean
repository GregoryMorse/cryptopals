import GCM63CheckedCertificate63
import GCM63GHashBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Scan every checked linear-root candidate against the captured packet
masks. A 128-bit comparison, list update, or control step is charged 128
bit-position units; GHASH uses its source-shaped bit-work trace. -/
namespace Cryptopals.GCM63CandidateScanBitWork63

abbrev Word := GF128Bit.Word
abbrev Packet := List Word × Word

def recoveredMaskWithBitWork (candidate : Word) (packet : Packet) :
    Word × Nat :=
  let hashed := GCM63GHashBitWork63.ghashWithBitWork
    candidate packet.1
  (packet.2 ^^^ hashed.1, hashed.2 + 128)

theorem recovered_mask_result (candidate : Word) (packet : Packet) :
    (recoveredMaskWithBitWork candidate packet).1 =
      GF128WordRoot.recoveredMask candidate packet := by
  simp [recoveredMaskWithBitWork, GF128WordRoot.recoveredMask,
    GCM63GHashBitWork63.ghash_result]

theorem recovered_mask_charge_le (candidate : Word) (packet : Packet) :
    (recoveredMaskWithBitWork candidate packet).2 ≤
      115328 * packet.1.length + 128 := by
  exact Nat.add_le_add_right
    (GCM63GHashBitWork63.ghash_charge_le candidate packet.1) 128

def matchOthersWithBitWork (candidate referenceMask : Word) :
    List Packet → Bool × Nat
  | [] => (true, 0)
  | packet :: rest =>
      let mask := recoveredMaskWithBitWork candidate packet
      let later := matchOthersWithBitWork candidate referenceMask rest
      ( (mask.1 == referenceMask) && later.1,
        mask.2 + 256 + later.2)

theorem match_others_result (candidate referenceMask : Word)
    (others : List Packet) :
    (matchOthersWithBitWork candidate referenceMask others).1 =
      decide (∀ packet ∈ others,
        GF128WordRoot.recoveredMask candidate packet = referenceMask) := by
  induction others with
  | nil => simp [matchOthersWithBitWork]
  | cons packet rest ih =>
      simp only [matchOthersWithBitWork, recovered_mask_result, ih]
      by_cases equal :
          GF128WordRoot.recoveredMask candidate packet = referenceMask
      · simp [equal]
      · simp [equal]

theorem match_others_charge_le (candidate referenceMask : Word)
    (others : List Packet) (width : Nat)
    (bounded : ∀ packet ∈ others, packet.1.length ≤ width) :
    (matchOthersWithBitWork candidate referenceMask others).2 ≤
      others.length * (115328 * width + 384) := by
  induction others with
  | nil => simp [matchOthersWithBitWork]
  | cons packet rest ih =>
      have head := bounded packet List.mem_cons_self
      have tail := ih (fun later member =>
        bounded later (List.mem_cons_of_mem packet member))
      have charge := recovered_mask_charge_le candidate packet
      have scaled := Nat.mul_le_mul_left 115328 head
      change (recoveredMaskWithBitWork candidate packet).2 + 256 +
          (matchOthersWithBitWork candidate referenceMask rest).2 ≤
        (rest.length + 1) * (115328 * width + 384)
      calc
        _ ≤ (115328 * width + 384) +
            rest.length * (115328 * width + 384) := by omega
        _ = _ := by ring

def candidateConsistentWithBitWork (candidate : Word)
    (reference : Packet) (others : List Packet) : Bool × Nat :=
  let referenceMask := recoveredMaskWithBitWork candidate reference
  let compared := matchOthersWithBitWork candidate referenceMask.1 others
  (compared.1, referenceMask.2 + compared.2)

theorem candidate_consistent_result (candidate : Word)
    (reference : Packet) (others : List Packet) :
    (candidateConsistentWithBitWork candidate reference others).1 =
      GF128WordRoot.candidateConsistent candidate reference others := by
  unfold candidateConsistentWithBitWork
    GF128WordRoot.candidateConsistent
  dsimp only
  rw [match_others_result, recovered_mask_result]

theorem candidate_consistent_charge_le (candidate : Word)
    (reference : Packet) (others : List Packet) (width : Nat)
    (referenceBound : reference.1.length ≤ width)
    (othersBound : ∀ packet ∈ others, packet.1.length ≤ width) :
    (candidateConsistentWithBitWork candidate reference others).2 ≤
      (others.length + 1) * (115328 * width + 384) := by
  have referenceCharge := recovered_mask_charge_le candidate reference
  have othersCharge := match_others_charge_le candidate
    (recoveredMaskWithBitWork candidate reference).1
    others width othersBound
  have scaled := Nat.mul_le_mul_left 115328 referenceBound
  have referenceCap :
      (recoveredMaskWithBitWork candidate reference).2 ≤
        115328 * width + 384 := by omega
  change (recoveredMaskWithBitWork candidate reference).2 +
      (matchOthersWithBitWork candidate
        (recoveredMaskWithBitWork candidate reference).1 others).2 ≤
      (others.length + 1) * (115328 * width + 384)
  calc
    _ ≤ (115328 * width + 384) +
        others.length * (115328 * width + 384) := by omega
    _ = _ := by ring

def matchingWithBitWork (candidates : List Word)
    (reference : Packet) (others : List Packet) :
    List Word × Nat :=
  match candidates with
  | [] => ([], 0)
  | candidate :: rest =>
      let checked := candidateConsistentWithBitWork
        candidate reference others
      let later := matchingWithBitWork rest reference others
      (if checked.1 then candidate :: later.1 else later.1,
        checked.2 + 128 + later.2)

theorem matching_result (candidates : List Word)
    (reference : Packet) (others : List Packet) :
    (matchingWithBitWork candidates reference others).1 =
      candidates.filter (fun candidate =>
        GF128WordRoot.candidateConsistent candidate reference others) := by
  induction candidates with
  | nil => rfl
  | cons candidate rest ih =>
      simp only [matchingWithBitWork, List.filter_cons]
      rw [candidate_consistent_result, ih]

theorem matching_charge_le (candidates : List Word)
    (reference : Packet) (others : List Packet) (width : Nat)
    (referenceBound : reference.1.length ≤ width)
    (othersBound : ∀ packet ∈ others, packet.1.length ≤ width) :
    (matchingWithBitWork candidates reference others).2 ≤
      candidates.length *
        ((others.length + 1) * (115328 * width + 384) + 128) := by
  induction candidates with
  | nil => simp [matchingWithBitWork]
  | cons candidate rest ih =>
      have head := candidate_consistent_charge_le candidate
        reference others width referenceBound othersBound
      change (candidateConsistentWithBitWork candidate
          reference others).2 + 128 +
          (matchingWithBitWork rest reference others).2 ≤
        (rest.length + 1) *
          ((others.length + 1) * (115328 * width + 384) + 128)
      calc
        _ ≤ ((others.length + 1) *
              (115328 * width + 384) + 128) +
            rest.length * ((others.length + 1) *
              (115328 * width + 384) + 128) := by omega
        _ = _ := by ring

theorem matching_cap_four_five (candidates : List Word)
    (reference : Packet) (others : List Packet)
    (candidateCount : candidates.length ≤ 4)
    (referenceWidth : reference.1.length ≤ 5)
    (othersCount : others.length = 2)
    (othersWidth : ∀ packet ∈ others, packet.1.length ≤ 5) :
    (matchingWithBitWork candidates reference others).2 ≤
      6924800 := by
  have work := matching_charge_le candidates reference others 5
    referenceWidth othersWidth
  rw [othersCount] at work
  omega

def recoverCheckedWithBitWork (left right third : List Word)
    (leftTag rightTag thirdTag certificate : Word) :
    Option Word × Nat :=
  let coefficients := GCM63CheckedCertificate63.checkedCoefficients
    left right leftTag rightTag
  match PolynomialWordRootReadout63.computedWordRoots coefficients with
  | none => (none, 128)
  | some roots =>
      let matched := matchingWithBitWork (roots.map Prod.fst)
        (left, leftTag) [(right, rightTag), (third, thirdTag)]
      (if decide (certificate ∈ matched.1) then some certificate else none,
        matched.2 + 128 * (matched.1.length + 1))

theorem recover_checked_with_work_result
    (left right third : List Word)
    (leftTag rightTag thirdTag certificate : Word) :
    (recoverCheckedWithBitWork left right third
      leftTag rightTag thirdTag certificate).1 =
      GCM63CheckedCertificate63.recoverChecked
        left right third leftTag rightTag thirdTag certificate := by
  unfold recoverCheckedWithBitWork
    GCM63CheckedCertificate63.recoverChecked
  cases found : PolynomialWordRootReadout63.computedWordRoots
      (GCM63CheckedCertificate63.checkedCoefficients
        left right leftTag rightTag) with
  | none => simp [found]
  | some roots =>
      simp only [found, Option.bind_some]
      rw [matching_result]

theorem recover_checked_scan_cap
    (left right third : List Word)
    (leftTag rightTag thirdTag certificate : Word)
    (roots : List (Word × Nat))
    (found : PolynomialWordRootReadout63.computedWordRoots
      (GCM63CheckedCertificate63.checkedCoefficients
        left right leftTag rightTag) = some roots)
    (rootCount : roots.length ≤ 4)
    (leftWidth : left.length ≤ 5)
    (rightWidth : right.length ≤ 5)
    (thirdWidth : third.length ≤ 5) :
    (recoverCheckedWithBitWork left right third
      leftTag rightTag thirdTag certificate).2 ≤
        6925440 := by
  let candidates := roots.map Prod.fst
  let reference : Packet := (left, leftTag)
  let others : List Packet := [(right, rightTag), (third, thirdTag)]
  have candidateCount : candidates.length ≤ 4 := by
    simpa [candidates] using rootCount
  have referenceWidth : reference.1.length ≤ 5 := leftWidth
  have othersWidth : ∀ packet ∈ others, packet.1.length ≤ 5 := by
    intro packet member
    simp [others] at member
    rcases member with first | second
    · subst packet
      exact rightWidth
    · subst packet
      exact thirdWidth
  have matchedCharge := matching_cap_four_five candidates
    reference others candidateCount referenceWidth (by simp [others])
    othersWidth
  have matchedLength :
      (matchingWithBitWork candidates reference others).1.length ≤ 4 := by
    rw [matching_result]
    exact (List.length_filter_le _ candidates).trans candidateCount
  dsimp [candidates, reference, others] at matchedCharge matchedLength
  simp only [recoverCheckedWithBitWork, found]
  omega
end Cryptopals.GCM63CandidateScanBitWork63