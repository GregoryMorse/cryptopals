import SchoofDivisionWrapperWork
import SchoofKaratsubaBitBudget
import SchoofInverseBridge

set_option autoImplicit false

/-! Sharp source-array length bounds for extended polynomial Euclid.
The coefficient/opposite-remainder potential covers every product and
the final discarded coefficient, including an initial short dividend. -/
namespace Cryptopals.SchoofPolynomialArrayBounds

open SchoofIntBridge SchoofCanonicalCoefficients

theorem canonical_cells (p : Nat) (positive : 0<p) (values : List Int)
    (canonical : normalizeFieldArray p values = values) : Canonical p values := by
  rw [← canonical]
  exact normalized_canonical p positive values

theorem add_length (p : Nat) (left right : List Int) :
    (addIntegerLists p left right).length = max left.length right.length := by
  induction left generalizing right with
  | nil => simp [addIntegerLists]
  | cons head rest ih =>
      cases right with
      | nil => simp [addIntegerLists]
      | cons next tail => simp only [addIntegerLists,List.length_cons,ih]; omega

theorem source_add_length (p : Nat) (left right : List Int) :
    (sourceIntegerAdd p left right).length ≤ max left.length right.length := by
  have bound := normalizeFieldArray_length_le p (addIntegerLists p left right)
  change (normalizeFieldArray p (addIntegerLists p left right)).length ≤ _
  simpa only [add_length] using bound

theorem source_neg_length (p : Nat) (values : List Int) :
    (sourceIntegerNeg p values).length ≤ values.length := by
  change (normalizeFieldArray p (values.map (fun value => -value))).length ≤ _
  simpa only [List.length_map] using normalizeFieldArray_length_le p (values.map (fun value => -value))

theorem source_difference_length (p : Nat) (left right : List Int) :
    (sourceIntegerDifference p left right).length ≤ max left.length right.length := by
  have added := source_add_length p left (sourceIntegerNeg p right)
  have negated := source_neg_length p right
  change (sourceIntegerAdd p left (sourceIntegerNeg p right)).length ≤ max left.length right.length
  omega

theorem product_length (p : Nat) (left right : List Int) :
    (multiplyIntegerLoops p left right).length ≤
      if left = [] ∨ right = [] then 0 else left.length+right.length-1 := by
  rw [← SchoofSchoolbookBounds.source_normalization]
  exact (normalizeFieldArray_length_le p _).trans_eq (SchoofSchoolbookBounds.convolution_length left right)

theorem product_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (multiplyIntegerLoops p left right) = multiplyIntegerLoops p left right :=
  normalizeFieldArray_multiplyIntegerLoops p left right

theorem source_add_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (sourceIntegerAdd p left right) = sourceIntegerAdd p left right :=
  normalizeFieldArray_idempotent p (addIntegerLists p left right)

theorem source_neg_canonical (p : Nat) (values : List Int) :
    normalizeFieldArray p (sourceIntegerNeg p values) = sourceIntegerNeg p values :=
  normalizeFieldArray_idempotent p (values.map (fun value => -value))

theorem source_difference_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (sourceIntegerDifference p left right) = sourceIntegerDifference p left right :=
  source_add_canonical p left (sourceIntegerNeg p right)

theorem quotient_length (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) :
    (sourceDivisionResult p initial input lead inverse law).1.length ≤ input.length-initial.length := by
  let values := normalizeFieldArray p input
  let quotient := List.replicate (values.length-initial.length) (0:Int)
  have raw := SchoofDivisionLoopWork.quotient_length p initial lead inverse law values quotient
    (by simp [quotient]) (by intro index within _; simp [quotient])
  have finalBound := normalizeFieldArray_length_le p
    (SchoofDivisionLoopWork.run p initial lead inverse law values quotient (by simp [quotient])
      (by intro index within _; simp [quotient])).quotient
  have exactResult := SchoofDivisionWrapperWork.result_exact p initial input lead inverse law
  have resultLength := congrArg (fun result : List Int × List Int => result.1.length) exactResult
  change (normalizeFieldArray p (SchoofDivisionWrapperWork.execute p initial input lead inverse law).quotient).length = _ at resultLength
  have prepared := normalizeFieldArray_length_le p input
  simp only [quotient,List.length_replicate] at raw
  change (SchoofDivisionWrapperWork.execute p initial input lead inverse law).quotient.length =
    (normalizeFieldArray p input).length-initial.length at raw
  change (normalizeFieldArray p (SchoofDivisionWrapperWork.execute p initial input lead inverse law).quotient).length ≤
    (SchoofDivisionWrapperWork.execute p initial input lead inverse law).quotient.length at finalBound
  omega

theorem empty_quotient_of_short (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) (short : input.length < initial.length+1) :
    (sourceDivisionResult p initial input lead inverse law).1 = [] := by
  apply List.eq_nil_of_length_eq_zero
  have bound := quotient_length p initial input lead inverse law
  omega

def Potential (limit : Nat) (oldR right oldC coefficient : List Int) : Prop :=
  oldC.length+right.length ≤ limit ∧ coefficient.length+oldR.length ≤ limit

theorem initial_potential (oldR right : List Int) : Potential (max right.length (oldR.length+1)) oldR right [] [1] := by
  constructor <;> simp only [List.length_nil,List.length_singleton,Nat.zero_add] <;> omega

theorem product_potential (p limit : Nat) [Fact (Nat.Prime p)]
    (oldR initial oldC coefficient : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1)
    (valid : Potential limit oldR (initial ++ [lead]) oldC coefficient) :
    (multiplyIntegerLoops p (sourceDivisionResult p initial oldR lead inverse law).1 coefficient).length+
      (initial ++ [lead]).length ≤ limit := by
  have quotientBound := quotient_length p initial oldR lead inverse law
  have productBound := product_length p (sourceDivisionResult p initial oldR lead inverse law).1 coefficient
  obtain ⟨oldBound,currentBound⟩ := valid
  simp only [List.length_append,List.length_singleton] at *
  by_cases short : oldR.length < initial.length+1
  · rw [empty_quotient_of_short p initial oldR lead inverse law short] at productBound ⊢
    simp only [true_or,↓reduceIte] at productBound
    omega
  · split_ifs at productBound with empty
    · omega
    · have qPositive : 0 < (sourceDivisionResult p initial oldR lead inverse law).1.length := by
        exact List.length_pos_iff.mpr (fun zero => empty (Or.inl zero))
      have cPositive : 0 < coefficient.length := List.length_pos_iff.mpr (fun zero => empty (Or.inr zero))
      omega

theorem next_potential (p limit : Nat) [Fact (Nat.Prime p)]
    (oldR initial oldC coefficient : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1)
    (valid : Potential limit oldR (initial ++ [lead]) oldC coefficient) :
    let division := sourceDivisionResult p initial oldR lead inverse law
    Potential limit (initial ++ [lead]) division.2 coefficient
      (sourceIntegerDifference p oldC (multiplyIntegerLoops p division.1 coefficient)) := by
  have productBound := product_potential p limit oldR initial oldC coefficient lead inverse law valid
  have nextBound := source_difference_length p oldC
    (multiplyIntegerLoops p (sourceDivisionResult p initial oldR lead inverse law).1 coefficient)
  have remainderBound := (sourceDivisionResult_certificate p initial oldR lead inverse law).2
  have remainderLength : (sourceDivisionResult p initial oldR lead inverse law).2.length ≤ oldR.length := by
    have normalization := normalizeFieldArray_length_le p oldR
    have telescope := SchoofDivisionLoopWork.pops_telescope p initial lead inverse law
      (normalizeFieldArray p oldR) (List.replicate ((normalizeFieldArray p oldR).length-initial.length) (0:Int))
      (by simp) (by intro index within _; simp)
    have exactResult := SchoofDivisionWrapperWork.result_exact p initial oldR lead inverse law
    have resultLength := congrArg (fun result : List Int × List Int => result.2.length) exactResult
    change (SchoofDivisionWrapperWork.execute p initial oldR lead inverse law).values.length = _ at resultLength
    change (SchoofDivisionWrapperWork.execute p initial oldR lead inverse law).pops +
      (SchoofDivisionWrapperWork.execute p initial oldR lead inverse law).values.length = _ at telescope
    omega
  obtain ⟨oldBound,currentBound⟩ := valid
  dsimp only [Potential]
  constructor <;> omega

theorem potential_sizes (limit : Nat) (oldR right oldC coefficient : List Int)
    (valid : Potential limit oldR right oldC coefficient) :
    oldR.length ≤ limit ∧ right.length ≤ limit ∧ oldC.length ≤ limit ∧ coefficient.length ≤ limit := by
  obtain ⟨oldBound,currentBound⟩ := valid
  omega

end Cryptopals.SchoofPolynomialArrayBounds
