import SEAElkiesRootPrefixMeaning

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! The actual fixed filter strengthens generic quadratic extraction.
Its quadratic discriminant is a nonzero square: nonsquare rejection is
unreachable, while bounded nonresidue exhaustion is still possible. A
completed quadratic returns exactly two distinct roots, including signs. -/
namespace Cryptopals.SEAElkiesRootPrefixGeometry

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SEAEtaNewtonLayout

theorem fixed_large (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) : 7<p := by
  have relation := SEAElkiesFixedPrefixWork.returned_source csharp p ell a b integerRelation verification route value before
  have prelude := (SEAElkiesRelationPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value.source relation).1
  exact lt_of_le_of_lt (Nat.le_max_left 7 ell)
    (SEAElkiesParentPreludeWork.returned_domain csharp p ell a b value.source.j prelude).1

theorem fixed_degree_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    (denote p value.fixed).natDegree=value.fixed.length-1 := by
  rw [SEAElkiesFixedPrefixWork.returned_fixed csharp p ell a b integerRelation verification route value before]
  exact SEAElkiesFixedArrayMeaning.output_degree_length csharp p ell _

theorem quadratic_discriminant_square (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) :
    IsSquare (SEAElkiesRootDiscriminantWork.value (value.fixed.getD 0 0) (value.fixed.getD 1 0) : ZMod p) := by
  have degree := fixed_degree_length csharp p ell a b integerRelation verification route value before
  rw [length] at degree
  have splits := SEAElkiesFixedPrefixMeaning.returned_splits csharp p ell a b integerRelation verification route value before
  have nonconstant : (denote p value.fixed).natDegree≠0 := by omega
  obtain ⟨root,equation⟩ := splits.exists_eval_eq_zero (Polynomial.degree_ne_of_natDegree_ne nonconstant)
  obtain ⟨constant,linear,shape⟩ := SEAElkiesFixedPrefixMeaning.returned_quadratic_shape csharp p ell a b
    integerRelation verification route value before length
  rw [shape,SEAElkiesRootExtractionMeaning.eval_quadratic] at equation
  rw [shape]
  change IsSquare (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p)
  refine ⟨2*root+(linear : ZMod p),?_⟩
  rw [SEAElkiesRootDiscriminantWork.field_value]
  linear_combination -4*equation

theorem quadratic_discriminant_nonzero (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) :
    (SEAElkiesRootDiscriminantWork.value (value.fixed.getD 0 0) (value.fixed.getD 1 0) : ZMod p)≠0 := by
  have large := fixed_large csharp p ell a b integerRelation verification route value before
  have : NeZero (2 : ZMod p) := ⟨SEAElkiesRootCandidateWork.two_nonzero p (by omega)⟩
  have degree := fixed_degree_length csharp p ell a b integerRelation verification route value before
  rw [length] at degree
  have count := SEAElkiesFixedPrefixMeaning.returned_distinct_root_count csharp p ell a b integerRelation verification route value before
  have monic := SEAElkiesFixedPrefixMeaning.returned_monic csharp p ell a b integerRelation verification route value before
  obtain ⟨constant,linear,shape⟩ := SEAElkiesFixedPrefixMeaning.returned_quadratic_shape csharp p ell a b
    integerRelation verification route value before length
  intro zero
  rw [shape] at zero
  change (SEAElkiesRootDiscriminantWork.value constant linear : ZMod p)=0 at zero
  have rootLaw : (0 : ZMod p)^2=(linear : ZMod p)^2-4*(constant : ZMod p) := by
    rw [←SEAElkiesRootDiscriminantWork.field_value,zero]
    simp
  have subset : (denote p value.fixed).roots.toFinset⊆{-(linear : ZMod p)/2} := by
    intro x member
    have equation := (Polynomial.mem_roots monic.ne_zero).mp (Multiset.mem_toFinset.mp member)
    change Polynomial.eval x (denote p value.fixed)=0 at equation
    rw [shape,SEAElkiesRootExtractionMeaning.eval_quadratic] at equation
    have selected := (SEAEtaRootSelection59.quadratic_roots_iff (linear : ZMod p) (constant : ZMod p) 0 x rootLaw).mp equation
    simpa only [SEAEtaRootSelection59.quadratic_zero_discriminant_singleton,List.mem_singleton,Finset.mem_singleton] using selected
  have bound := Finset.card_le_card subset
  rw [Finset.card_singleton,count,degree] at bound
  norm_num at bound

theorem quadratic_no_nonsquare_rejection (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) :
    (SEAModularRootEntryWork.compute csharp p p.size
      (SEAElkiesRootDiscriminantWork.value (value.fixed.getD 0 0) (value.fixed.getD 1 0))).value≠.ok none := by
  intro rejected
  have large := fixed_large csharp p ell a b integerRelation verification route value before
  have nonsquare := (SEAModularRootCorrespondence.none_iff_nonsquare csharp p (by omega) p.size _).mp rejected
  exact nonsquare (quadratic_discriminant_square csharp p ell a b integerRelation verification route value before length)

theorem quadratic_deferral_iff_exhausted (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) :
    (SEAElkiesRootExtractionWork.compute csharp p value.fixed).value=none ↔
      (SEAModularRootEntryWork.compute csharp p p.size
        (SEAElkiesRootDiscriminantWork.value (value.fixed.getD 0 0) (value.fixed.getD 1 0))).value=.error () := by
  have large := fixed_large csharp p ell a b integerRelation verification route value before
  rw [SEAElkiesRootExtractionWork.quadratic_result csharp p value.fixed length]
  rw [SEAElkiesQuadraticRootMeaning.none_iff_square_unsuccessful csharp p (by omega)]
  simp only [quadratic_no_nonsquare_rejection csharp p ell a b integerRelation verification route value before length,false_or]

theorem quadratic_shortcut_completes (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) (shortcut : p%4=3) :
    ∃ roots,(SEAElkiesRootExtractionWork.compute csharp p value.fixed).value=some roots := by
  have large := fixed_large csharp p ell a b integerRelation verification route value before
  rw [SEAElkiesRootExtractionWork.quadratic_result csharp p value.fixed length]
  exact SEAElkiesQuadraticRootMeaning.bounded_square_completion csharp p (by omega) _ _
    (quadratic_discriminant_square csharp p ell a b integerRelation verification route value before length)
    (fun slow => False.elim (slow shortcut))

theorem quadratic_deferral_iff_no_bounded_nonresidue (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesFixedPrefixWork.Value)
    (before : (SEAElkiesFixedPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.fixed.length=3) (slow : p%4≠3) :
    (SEAElkiesRootExtractionWork.compute csharp p value.fixed).value=none ↔
      ¬∃ candidate,2≤candidate ∧ candidate<2+p.size ∧ candidate<p ∧ (candidate : ZMod p)^((p-1)/2) = -1 := by
  have large := fixed_large csharp p ell a b integerRelation verification route value before
  have nonzero := quadratic_discriminant_nonzero csharp p ell a b integerRelation verification route value before length
  have square := quadratic_discriminant_square csharp p ell a b integerRelation verification route value before length
  have odd : p%2=1 := by
    obtain ⟨k,form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
    omega
  have euler := SEATonelliSource59.square_euler p odd _ nonzero square
  rw [quadratic_deferral_iff_exhausted csharp p ell a b integerRelation verification route value before length]
  exact SEAElkiesQuadraticRootMeaning.exhausted_iff_no_bounded_nonresidue csharp p (by omega) _ _ nonzero euler slow

theorem returned_count_matches_array (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.roots.length=value.source.fixed.length-1 := by
  rw [SEAElkiesRootPrefixMeaning.returned_root_count csharp p ell a b integerRelation verification route value returned]
  exact fixed_degree_length csharp p ell a b integerRelation verification route value.source
    (SEAElkiesRootPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value returned).1

theorem returned_quadratic_two_distinct (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value))
    (length : value.source.fixed.length=3) : value.roots.length=2 ∧ (castCoefficients p value.roots).Nodup := by
  refine ⟨?_,SEAElkiesRootPrefixMeaning.returned_field_nodup csharp p ell a b integerRelation verification route value returned⟩
  rw [returned_count_matches_array csharp p ell a b integerRelation verification route value returned,length]

end Cryptopals.SEAElkiesRootPrefixGeometry
