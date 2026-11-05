import SEAElkiesQuadraticRootWork
import SEAEtaRootSelection59

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! Exact root-set meaning of quadratic extraction. A successful charged
square-root computation supplies the discriminant equation; neither a
root nor a favorable search outcome is an input certificate. Exhaustion
and nonsquare rejection remain distinct mathematical outcomes. -/
namespace Cryptopals.SEAElkiesQuadraticRootMeaning

open SchoofIntBridge SEAElkiesQuadraticRootWork

theorem cast_coefficients_map (p : Nat) (values : List Int) :
    SchoofIntBridge.castCoefficients p values=List.map (fun value : Int => (value : ZMod p)) values := by
  induction values with
  | nil => rfl
  | cons value rest ih => simp only [SchoofIntBridge.castCoefficients,List.map_cons,ih]

theorem returned_ordered (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) : roots.SortedLT := by
  obtain ⟨_,left,right,_,_,_,actual⟩ := returned_inputs csharp p constant linear roots returned
  rw [actual]
  exact SEAElkiesRootPairWork.sorted left right

theorem returned_nodup (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) : roots.Nodup :=
  (returned_ordered csharp p constant linear roots returned).nodup

theorem returned_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) : roots.length≤2 ∧ roots≠[] := by
  obtain ⟨_,left,right,_,_,_,actual⟩ := returned_inputs csharp p constant linear roots returned
  rw [actual]
  exact ⟨SEAElkiesRootPairWork.length_bound left right,SEAElkiesRootPairWork.nonempty left right⟩

theorem returned_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) : SchoofCanonicalCoefficients.Canonical p roots := by
  obtain ⟨root,left,right,_,negative,positive,actual⟩ := returned_inputs csharp p constant linear roots returned
  rw [actual]
  exact SEAElkiesRootPairWork.canonical p left right
    (SEAElkiesRootCandidateWork.returned_canonical csharp p (Fact.out : Nat.Prime p).pos true linear root left negative)
    (SEAElkiesRootCandidateWork.returned_canonical csharp p (Fact.out : Nat.Prime p).pos false linear root right positive)

theorem returned_bits (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (roots : List Int)
    (returned : (compute csharp p constant linear).value=some roots) : SEASeriesReductionWork.Bounded roots p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size
    (returned_canonical csharp p constant linear roots returned value member) (Nat.le_refl _)

theorem returned_root_set (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (constant linear : Int) (roots : List Int) (returned : (compute csharp p constant linear).value=some roots) (x : ZMod p) :
    x∈SchoofIntBridge.castCoefficients p roots ↔ x^2+(linear : ZMod p)*x+(constant : ZMod p)=0 := by
  obtain ⟨root,left,right,square,negative,positive,actual⟩ := returned_inputs csharp p constant linear roots returned
  have rootLaw := (SEAModularRootCorrespondence.returned_root_sound csharp p p.size
    (SEAElkiesRootDiscriminantWork.value constant linear) root square).1
  rw [SEAElkiesRootDiscriminantWork.field_value] at rootLaw
  have leftField : (left : ZMod p)=(-(linear : ZMod p)-(root : ZMod p))/2 := by
    simpa only [SEAElkiesRootCandidateWork.sign,ite_true,Int.cast_neg,Int.cast_one,
      neg_one_mul,sub_eq_add_neg] using SEAElkiesRootCandidateWork.returned_field csharp p true linear root left negative
  have rightField : (right : ZMod p)=(-(linear : ZMod p)+(root : ZMod p))/2 := by
    simpa only [SEAElkiesRootCandidateWork.sign,Bool.false_eq_true,ite_false,Int.cast_one,_root_.one_mul] using
      SEAElkiesRootCandidateWork.returned_field csharp p false linear root right positive
  have membership : x∈SchoofIntBridge.castCoefficients p roots ↔ x=(-(linear : ZMod p)-(root : ZMod p))/2 ∨
      x=(-(linear : ZMod p)+(root : ZMod p))/2 := by
    rw [actual,cast_coefficients_map]
    constructor
    · intro mapped
      obtain ⟨value,member,equal⟩ := (List.mem_map.mp mapped :
        ∃ value : Int,value∈SEAElkiesRootPairWork.values left right ∧ (value : ZMod p)=x)
      rcases (SEAElkiesRootPairWork.mem_values left right value).mp member with rfl|rfl
      · exact Or.inl (equal.symm.trans leftField)
      · exact Or.inr (equal.symm.trans rightField)
    · rintro (equal|equal)
      · exact List.mem_map.mpr ⟨left,(SEAElkiesRootPairWork.mem_values left right left).mpr (Or.inl rfl),leftField.trans equal.symm⟩
      · exact List.mem_map.mpr ⟨right,(SEAElkiesRootPairWork.mem_values left right right).mpr (Or.inr rfl),rightField.trans equal.symm⟩
  rw [membership]
  have : NeZero (2 : ZMod p) := ⟨SEAElkiesRootCandidateWork.two_nonzero p large⟩
  simpa only [SEAEtaRootSelection59.quadraticCandidates,List.mem_eraseDups,List.mem_cons,
    List.not_mem_nil,or_false] using
      (SEAEtaRootSelection59.quadratic_roots_iff (linear : ZMod p) (constant : ZMod p) (root : ZMod p) x rootLaw).symm

theorem none_iff_square_unsuccessful (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (constant linear : Int) : (compute csharp p constant linear).value=none ↔
    (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.ok none ∨
    (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.error () := by
  constructor
  · intro absent
    cases square : (SEAModularRootEntryWork.compute csharp p p.size
        (SEAElkiesRootDiscriminantWork.value constant linear)).value with
    | error error => cases error; exact Or.inr rfl
    | ok result =>
        cases result with
        | none => exact Or.inl rfl
        | some root =>
            obtain ⟨roots,returned⟩ := square_success_returns csharp p large constant linear root square
            rw [absent] at returned
            cases returned
  · rintro (rejected|exhausted)
    · rw [rejected_square_prefix csharp p constant linear rejected]
    · rw [exhausted_square_prefix csharp p constant linear exhausted]

theorem nonsquare_defers_without_inverse (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (constant linear : Int) (nonsquare : ¬IsSquare (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p)) :
    (compute csharp p constant linear).value=none ∧ (compute csharp p constant linear).inverseCalls=0 := by
  have rejected := (SEAModularRootCorrespondence.none_iff_nonsquare csharp p large p.size
    (SEAElkiesRootDiscriminantWork.value constant linear)).mpr nonsquare
  rw [rejected_square_prefix csharp p constant linear rejected]
  exact ⟨rfl,rfl⟩

theorem bounded_square_completion (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (constant linear : Int) (square : IsSquare (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p))
    (available : p%4≠3 → ∃ candidate,SEATonelliParameters59.nonresidueScan p p.size 2=some candidate) :
    ∃ roots,(compute csharp p constant linear).value=some roots := by
  obtain ⟨root,returned,_,_⟩ := SEAManualSquareRoot59.manual_square_completes p large p.size
    (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p) square available
  apply square_success_returns csharp p large constant linear root
  rw [SEAModularRootCorrespondence.compute_erasure]
  exact returned

theorem exhausted_iff_no_bounded_nonresidue (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (constant linear : Int) (nonzero : (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p)≠0)
    (euler : (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p)^((p-1)/2)=1) (slow : p%4≠3) :
    (SEAModularRootEntryWork.compute csharp p p.size (SEAElkiesRootDiscriminantWork.value constant linear)).value=.error () ↔
      ¬∃ candidate,2≤candidate ∧ candidate<2+p.size ∧ candidate<p ∧ (candidate : ZMod p)^((p-1)/2) = -1 := by
  rw [SEAModularRootCorrespondence.exhausted_iff csharp p large p.size _ nonzero euler slow]
  exact SEATonelliParameters59.nonresidue_scan_none_iff p p.size 2

end Cryptopals.SEAElkiesQuadraticRootMeaning
