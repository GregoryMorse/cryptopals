import SEAElkiesScanFieldMeaning
import SEAElkiesCandidateOperand

set_option autoImplicit false
set_option Elab.async false

/-! Decode the whole completed field scan into its elliptic-curve group,
including infinity and vertical/equal-point addition. All operation laws
come from the established projective geometry, not callback premises. -/
namespace Cryptopals.SEAElkiesScanGroupMeaning

variable {G : Type*} [AddCommGroup G] [DecidableEq G]

def groupStep (ell scalar : Nat) (target current : G) (history : List Nat) : List Nat :=
  history++(if target=current then [scalar] else [])++(if target=-current then [ell-scalar] else [])

def groupScan (ell : Nat) (target seed : G) : List Nat → G → List Nat → List Nat
  | [],_,history => history
  | scalar::rest,current,history =>
      let saved := groupStep ell scalar target current history
      if rest.isEmpty then saved else groupScan ell target seed rest (current+seed) saved

theorem step_sound (point target : G) (ell scalar : Nat) (order : addOrderOf point=ell)
    (inside : scalar ≤ ell) (history : List Nat)
    (previous : ∀ value ∈ history, target=value • point) :
    ∀ value ∈ groupStep ell scalar target (scalar • point) history, target=value • point := by
  intro value member
  have opposite := SEAElkiesCyclicKernel.complementary_multiples point ell (ell-scalar) scalar order (by omega)
  unfold groupStep at member
  rcases List.mem_append.mp member with earlier|negative
  · rcases List.mem_append.mp earlier with old|positive
    · exact previous value old
    · by_cases hit : target=scalar • point
      · rw [ite_eq_left hit] at positive
        have same := List.mem_singleton.mp positive
        subst value
        exact hit
      · rw [ite_eq_right hit] at positive
        cases positive
  · by_cases hit : target=-(scalar • point)
    · rw [ite_eq_left hit] at negative
      have same := List.mem_singleton.mp negative
      subst value
      exact hit.trans opposite.symm
    · rw [ite_eq_right hit] at negative
      cases negative

theorem scan_sound (point target : G) (ell : Nat) (order : addOrderOf point=ell)
    (start rows : Nat) (inside : start+rows ≤ ell) (history : List Nat)
    (previous : ∀ value ∈ history, target=value • point) :
    ∀ value ∈ groupScan ell target point (List.range' start rows) (start • point) history,
      target=value • point := by
  induction rows generalizing start history with
  | zero => exact previous
  | succ rows ih =>
      have saved := step_sound point target ell start order (by omega) history previous
      rw [List.range'_succ,groupScan]
      by_cases empty : rows=0
      · subst rows
        simpa only [List.range'_zero,List.isEmpty_nil,ite_true] using saved
      · have notEmpty : (List.range' (start+1) rows).isEmpty=false := by
          cases rows with
          | zero => contradiction
          | succ n => simp [List.range'_succ]
        simp only [notEmpty,Bool.false_eq_true,ite_false]
        have next : start • point+point=(start+1) • point := by simp [add_nsmul]
        rw [next]
        exact ih (start+1) (by omega) _ saved

omit [DecidableEq G] in
theorem scalar_unique (point target : G) (ell left right : Nat) (order : addOrderOf point=ell)
    (hl : left < ell) (hr : right < ell) (a : target=left • point) (b : target=right • point) : left=right :=
  nsmul_injOn_Iio_addOrderOf (x := point) (by simpa only [Set.mem_Iio,order] using hl)
    (by simpa only [Set.mem_Iio,order] using hr) (a.symm.trans b)

variable {K : Type*} [Field K] [DecidableEq K]

open SchoofProjectiveScale SchoofProjectiveGroup QuadraticTwistCount
open SEAElkiesScanFieldMeaning SEAElkiesCandidateOperand
open SEAElkiesSignedRowMeaning (opposite)

theorem field_step_group (ell scalar : Nat) (a b : K) (target current : Certified a b) (history : List Nat) :
    fieldStep ell scalar target.raw current.raw history=groupStep ell scalar (decoded target) (decoded current) history := by
  have plus := samePoint_iff_decode_eq a b target.raw current.raw target.onCurve current.onCurve
  change SchoofProjective.samePoint target.raw current.raw ↔ decoded target=decoded current at plus
  have minus := samePoint_iff_decode_eq a b target.raw (negCertified a b current).raw
    target.onCurve (negCertified a b current).onCurve
  change SchoofProjective.samePoint target.raw (opposite current.raw) ↔ decoded target=decoded (negCertified a b current) at minus
  rw [decoded_negCertified] at minus
  simp only [fieldStep,groupStep,plus,minus]

theorem field_scan_group (ell : Nat) (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2:K)≠0) (target seed : Certified a b) (rows : List Nat)
    (current : Certified a b) (history : List Nat) :
    fieldScan ell a target.raw seed.raw rows current.raw history=
      groupScan ell (decoded target) (decoded seed) rows (decoded current) history := by
  induction rows generalizing current history with
  | nil => rfl
  | cons scalar rest ih =>
      rw [fieldScan,groupScan,field_step_group]
      by_cases empty : rest.isEmpty=true
      · simp only [empty,ite_true]
      · simp only [empty,Bool.false_eq_true,ite_false]
        have tail := ih (SchoofProjectiveScale.add twoNonzero current seed)
          (groupStep ell scalar (decoded target) (decoded current) history)
        rw [decoded_add] at tail
        simpa only [SchoofProjectiveScale.add] using tail

end Cryptopals.SEAElkiesScanGroupMeaning
