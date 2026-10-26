import SchoofDivisionWeightedPublicSession

set_option autoImplicit false

/-! The public weighted routes compute the existing manually verified
division-polynomial arrays. Cost instrumentation cannot change their result.
Python's session bound explicitly sums independent fresh public calls. -/
namespace Cryptopals.SchoofDivisionWeightedAgreement

open SchoofIntBridge SchoofTorsionRing

theorem guard_natural_iff (p : Nat) (index : Int) :
    SchoofDivisionPublicGuard.rejects p index ↔ p ≤ 3 ∨ index.toNat=0 ∨ index.toNat%2≠1 := by
  unfold SchoofDivisionPublicGuard.rejects
  cases index <;> omega

theorem python_free_value (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) :
    (SchoofDivisionWeightedPublicFree.python p a b index).result=
      SchoofDivisionFree.divisionPolynomial p a b index.toNat := by
  by_cases bad : SchoofDivisionPublicGuard.rejects p index
  · rw [SchoofDivisionWeightedPublicFree.python_rejected p a b index bad]
    simp only [SchoofDivisionFree.divisionPolynomial,ite_eq_left ((guard_natural_iff p index).mp bad)]
  · have conditions := SchoofDivisionPublicGuard.accepted_conditions p index bad
    have within : p < 2^p.size := Nat.size_le.mp (Nat.le_refl _)
    have answer := SchoofDivisionWeightedPublicFree.python_accepted_bound p p.size
      (max a.natAbs.size b.natAbs.size) conditions.1 within a b (Nat.le_max_left _ _) (Nat.le_max_right _ _) index.toNat
    unfold SchoofDivisionWeightedPublicFree.python
    rw [SchoofDivisionWeightedProjection.accepted_exact p index [] _ bad]
    rw [answer.1]
    rw [SchoofDivisionFree.divisionPolynomial,ite_eq_right (by
      intro h; exact bad ((guard_natural_iff p index).mpr h)),
      SchoofDivisionFreeMemo.spec_returned p (a%(p:Int)) (b%(p:Int)) index.toNat (index.toNat+1) (by omega)]
    rw [Option.map_some,SchoofDivisionWeightedProjection.free_spec_canonical p conditions.1]

theorem python_tagged_value (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) :
    (SchoofDivisionWeightedPublicTagged.python p a b index).result=
      SchoofDivisionMemo.divisionPolynomialMemo p a b index.toNat := by
  by_cases bad : SchoofDivisionPublicGuard.rejects p index
  · rw [SchoofDivisionWeightedPublicTagged.python_rejected p a b index bad]
    simp only [SchoofDivisionMemo.divisionPolynomialMemo,ite_eq_left ((guard_natural_iff p index).mp bad)]
  · have conditions := SchoofDivisionPublicGuard.accepted_conditions p index bad
    have natural := SchoofDivisionPublicGuard.accepted_natural p index bad
    let half := SchoofDivisionEvenFinishWork.half p conditions.1
    let spec := SchoofDivisionMemo.spec p (a%(p:Int)) (b%(p:Int)) half
      (SchoofDivisionEvenFinishWork.half_law p conditions.1)
    have within : p < 2^p.size := Nat.size_le.mp (Nat.le_refl _)
    have answer := SchoofDivisionWeightedPublicTagged.python_accepted_bound p p.size
      (max a.natAbs.size b.natAbs.size) conditions.1 within a b (Nat.le_max_left _ _) (Nat.le_max_right _ _)
      index.toNat natural.1 natural.2.1
    have computed := SchoofDivisionWeightedMemo.tagged_bound false p p.size
      (SchoofDivisionWeightedMemo.keyBits index.toNat) index.toNat conditions.1 within
      (SchoofDivisionWeightedMemo.limit_bits index.toNat) (a%(p:Int)) (b%(p:Int)) half
      (SchoofCanonicalCoefficients.modulo_cell p (Fact.out : Nat.Prime p).pos a)
      (SchoofCanonicalCoefficients.modulo_cell p (Fact.out : Nat.Prime p).pos b)
      (SchoofDivisionEvenFinishWork.half_canonical p conditions.1)
      (SchoofDivisionEvenFinishWork.half_law p conditions.1) index.toNat (Nat.le_refl _)
      [] (SchoofMemoCacheQuery.empty_invariant _ _)
    have erased := SchoofDivisionWeightedMemo.tagged_erasure false p (a%(p:Int)) (b%(p:Int)) half
      (index.toNat+1) index.toNat []
    unfold SchoofWeightedMemo.erase at erased
    rw [computed.1,Option.map_some] at erased
    unfold SchoofDivisionWeightedPublicTagged.python
    rw [SchoofDivisionWeightedProjection.accepted_exact p index [] _ bad]
    rw [answer.1]
    rw [SchoofDivisionMemo.divisionPolynomialMemo,ite_eq_right (by
      intro h; exact bad ((guard_natural_iff p index).mpr h)),
      SchoofDivisionEvenFinishWork.half_computed p conditions.1]
    change some (spec index.toNat).coefficient =
      (SchoofDivisionMemo.memoPsi p (a%(p:Int)) (b%(p:Int)) half (index.toNat+1) index.toNat []).bind
        (fun pair => if pair.1.usesY then none else some pair.1.coefficient)
    rw [← erased]
    have noY := SchoofDivisionWeightedProjection.tagged_spec_no_y p (a%(p:Int)) (b%(p:Int)) half
      (SchoofDivisionEvenFinishWork.half_law p conditions.1) index.toNat natural.1 natural.2.1
    simp only [Option.bind_some,noY,Bool.false_eq_true,↓reduceIte]
    rfl

theorem python_routes_equal (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) (a b index : Int) :
    (SchoofDivisionWeightedPublicFree.python p a b index).result=
      (SchoofDivisionWeightedPublicTagged.python p a b index).result := by
  rw [python_free_value,python_tagged_value,SchoofDivisionMemo.divisionPolynomialMemo_eq p a b index.toNat large]
  exact SchoofDivisionFree.divisionPolynomial_eq_tagged p large a b index.toNat

theorem python_tagged_fresh_session_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight)
    (indices : List Int) :
    (indices.map (fun index => SchoofWeightedMemoBounds.total
      (SchoofDivisionWeightedPublicTagged.python p a b index))).sum ≤
      (indices.map (SchoofDivisionWeightedPublicTagged.pythonBudget height inputHeight)).sum := by
  apply List.sum_le_sum
  intro index member
  exact SchoofDivisionWeightedPublicTagged.python_bound p height inputHeight within a b index ha hb

theorem python_free_fresh_session_bound (p height inputHeight : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight)
    (indices : List Int) :
    (indices.map (fun index => SchoofWeightedMemoBounds.total
      (SchoofDivisionWeightedPublicFree.python p a b index))).sum ≤
      (indices.map (SchoofDivisionWeightedPublicFree.pythonBudget height inputHeight)).sum := by
  apply List.sum_le_sum
  intro index member
  exact SchoofDivisionWeightedPublicFree.python_bound p height inputHeight within a b index ha hb


theorem csharp_tagged_value (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) :
    (SchoofDivisionWeightedPublicTagged.csharpConstructed p a b index).result=
      (SchoofDivisionWeightedPublicTagged.python p a b index).result := by
  change (SchoofDivisionWeightedPublicTagged.csharp p (a%(p:Int)) (b%(p:Int)) index []).result=_
  by_cases bad : SchoofDivisionPublicGuard.rejects p index
  · rw [SchoofDivisionWeightedPublicTagged.csharp_rejected p _ _ index [] bad,
      SchoofDivisionWeightedPublicTagged.python_rejected p a b index bad]
  · have conditions := SchoofDivisionPublicGuard.accepted_conditions p index bad
    have natural := SchoofDivisionPublicGuard.accepted_natural p index bad
    have within : p < 2^p.size := Nat.size_le.mp (Nat.le_refl _)
    have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
    have cs := SchoofDivisionWeightedPublicTagged.csharp_accepted_bound p p.size
      (SchoofDivisionWeightedMemo.keyBits index.toNat) index.toNat conditions.1 within
      (SchoofDivisionWeightedMemo.limit_bits index.toNat) _ _ index cells.1 cells.2 bad (Nat.le_refl _)
      [] (SchoofMemoCacheQuery.empty_invariant _ _)
    have py := SchoofDivisionWeightedPublicTagged.python_accepted_bound p p.size
      (max a.natAbs.size b.natAbs.size) conditions.1 within a b (Nat.le_max_left _ _) (Nat.le_max_right _ _)
      index.toNat natural.1 natural.2.1
    rw [cs.1]
    unfold SchoofDivisionWeightedPublicTagged.python
    rw [SchoofDivisionWeightedProjection.accepted_exact p index [] _ bad]
    exact py.1.symm

theorem csharp_free_value (p : Nat) [Fact (Nat.Prime p)] (a b index : Int) :
    (SchoofDivisionWeightedPublicFree.csharpConstructed p a b index).result=
      (SchoofDivisionWeightedPublicFree.python p a b index).result := by
  change (SchoofDivisionWeightedPublicFree.csharp p (a%(p:Int)) (b%(p:Int)) index).result=_
  by_cases bad : SchoofDivisionPublicGuard.rejects p index
  · rw [SchoofDivisionWeightedPublicFree.csharp_rejected p _ _ index bad,
      SchoofDivisionWeightedPublicFree.python_rejected p a b index bad]
  · have conditions := SchoofDivisionPublicGuard.accepted_conditions p index bad
    have within : p < 2^p.size := Nat.size_le.mp (Nat.le_refl _)
    have cells := SchoofDivisionEvenFinishWork.input_cells p (Fact.out : Nat.Prime p).pos a b
    have cs := SchoofDivisionWeightedEntryCore.free_bound true p p.size conditions.1 within
      _ _ cells.1 cells.2 index.toNat
    have py := SchoofDivisionWeightedPublicFree.python_accepted_bound p p.size
      (max a.natAbs.size b.natAbs.size) conditions.1 within a b (Nat.le_max_left _ _) (Nat.le_max_right _ _) index.toNat
    unfold SchoofDivisionWeightedPublicFree.csharp SchoofDivisionWeightedPublicFree.python
    rw [SchoofDivisionWeightedProjection.accepted_exact p index [] _ bad,
      SchoofDivisionWeightedProjection.accepted_exact p index [] _ bad]
    exact cs.1.trans py.1.symm

theorem returned_classical_meaning (p : Nat) [Fact (Nat.Prime p)] (a b index : Int)
    (accepted : ¬ SchoofDivisionPublicGuard.rejects p index) (coefficients : List Int)
    (returned : (SchoofDivisionWeightedPublicTagged.python p a b index).result=some coefficients) :
    fromCoefficients (castCoefficients p coefficients)=
      (shortCurve (a:ZMod p) (b:ZMod p)).preΨ index := by
  have conditions := SchoofDivisionPublicGuard.accepted_conditions p index accepted
  have natural := SchoofDivisionPublicGuard.accepted_natural p index accepted
  rw [python_tagged_value,SchoofDivisionMemo.divisionPolynomialMemo_eq p a b index.toNat conditions.1] at returned
  have meaning := SchoofDivisionSource.divisionPolynomial_returned_meaning p a b index.toNat
    conditions.1 natural.1 natural.2.1 coefficients returned
  simpa only [natural.2.2] using meaning

end Cryptopals.SchoofDivisionWeightedAgreement
