import SchoofIntBridge

set_option autoImplicit false

/-! Reify a prime-field polynomial as the hosts' canonical low-first
integer array. This supplies the representation half of the bridge from
SEA's polynomial operands to Schoof's source-array zero test. -/
namespace Cryptopals.SEAElkiesArrayReification

open Polynomial SchoofTorsionRing SchoofIntBridge

noncomputable def fieldCoefficients (p : Nat)
    (q : Polynomial (ZMod p)) : List (ZMod p) :=
  List.ofFn (fun i : Fin (q.natDegree + 1) => q.coeff i)

theorem fieldCoefficients_length (p : Nat)
    (q : Polynomial (ZMod p)) :
    (fieldCoefficients p q).length = q.natDegree + 1 := by
  simp [fieldCoefficients]

theorem fieldCoefficients_correct (p : Nat)
    (q : Polynomial (ZMod p)) :
    fromCoefficients (fieldCoefficients p q) = q := by
  apply Polynomial.ext
  intro index
  by_cases within : index < q.natDegree + 1
  · rw [fromCoefficients_coeff_in_range _ index (by
      simpa [fieldCoefficients] using within)]
    simp only [fieldCoefficients, List.get_ofFn]
    simp
  · rw [fromCoefficients_coeff_outside _ index (by
      simpa [fieldCoefficients] using Nat.le_of_not_gt within)]
    exact (Polynomial.coeff_eq_zero_of_natDegree_lt (by omega : q.natDegree < index)).symm

noncomputable def integerCoefficients (p : Nat)
    (q : Polynomial (ZMod p)) : List Int :=
  (fieldCoefficients p q).map (fun coefficient => (coefficient.val : Int))

theorem integerCoefficients_length (p : Nat)
    (q : Polynomial (ZMod p)) :
    (integerCoefficients p q).length = q.natDegree + 1 := by
  simp [integerCoefficients, fieldCoefficients_length]

theorem integerCoefficients_correct (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) :
    fromCoefficients (castCoefficients p (integerCoefficients p q)) = q := by
  have liftBack (xs : List (ZMod p)) :
      castCoefficients p (xs.map (fun coefficient => (coefficient.val : Int))) = xs := by
    induction xs with
    | nil => rfl
    | cons coefficient rest ih =>
        change (((coefficient.val : Int) : ZMod p) ::
          castCoefficients p (rest.map (fun entry => (entry.val : Int)))) =
            coefficient :: rest
        rw [ih]
        simp
  have castBack : castCoefficients p (integerCoefficients p q) =
      fieldCoefficients p q := by
    exact liftBack _
  rw [castBack]
  exact fieldCoefficients_correct p q

noncomputable def canonicalCoefficients (p : Nat)
    (q : Polynomial (ZMod p)) : List Int :=
  normalizeFieldArray p (integerCoefficients p q)

theorem canonicalCoefficients_correct (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) :
    fromCoefficients (castCoefficients p (canonicalCoefficients p q)) = q := by
  rw [canonicalCoefficients, normalizeFieldArray_polynomial]
  exact integerCoefficients_correct p q

theorem canonicalCoefficients_canonical (p : Nat)
    (q : Polynomial (ZMod p)) :
    normalizeFieldArray p (canonicalCoefficients p q) =
      canonicalCoefficients p q := by
  exact normalizeFieldArray_idempotent p _

theorem canonicalCoefficients_zero (p : Nat) [Fact (Nat.Prime p)] :
    canonicalCoefficients p (0 : Polynomial (ZMod p)) = [] := by
  apply (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).2
  exact integerCoefficients_correct p _

theorem canonicalCoefficients_length_le (p : Nat)
    (q : Polynomial (ZMod p)) :
    (canonicalCoefficients p q).length ≤ q.natDegree + 1 := by
  exact (normalizeFieldArray_length_le p _).trans
    (integerCoefficients_length p q).le

noncomputable def canonicalPair (p : Nat)
    (value : Pair (Polynomial (ZMod p))) : Pair (List Int) :=
  ⟨canonicalCoefficients p value.constant,
    canonicalCoefficients p value.timesY⟩

theorem canonicalPair_correct (p : Nat) [Fact (Nat.Prime p)]
    (value : Pair (Polynomial (ZMod p))) :
    (⟨fromCoefficients (castCoefficients p (canonicalPair p value).constant),
      fromCoefficients (castCoefficients p (canonicalPair p value).timesY)⟩ :
      Pair (Polynomial (ZMod p))) = value := by
  apply Pair.ext
  · exact canonicalCoefficients_correct p value.constant
  · exact canonicalCoefficients_correct p value.timesY

theorem canonicalPair_canonical (p : Nat)
    (value : Pair (Polynomial (ZMod p))) :
    normalizeFieldArray p (canonicalPair p value).constant =
      (canonicalPair p value).constant ∧
    normalizeFieldArray p (canonicalPair p value).timesY =
      (canonicalPair p value).timesY := by
  exact ⟨canonicalCoefficients_canonical p value.constant,
    canonicalCoefficients_canonical p value.timesY⟩

theorem canonicalPair_empty_iff_zero (p : Nat) [Fact (Nat.Prime p)]
    (value : Pair (Polynomial (ZMod p))) :
    ((canonicalPair p value).constant = [] ∧
      (canonicalPair p value).timesY = []) ↔
      value = SchoofTorsionRing.zero := by
  constructor
  · intro empty
    apply Pair.ext
    · have correct := canonicalCoefficients_correct p value.constant
      have constantEmpty : canonicalCoefficients p value.constant = [] := empty.1
      rw [constantEmpty] at correct
      simpa [SchoofTorsionRing.zero, castCoefficients,
        fromCoefficients_empty] using correct.symm
    · have correct := canonicalCoefficients_correct p value.timesY
      have timesYEmpty : canonicalCoefficients p value.timesY = [] := empty.2
      rw [timesYEmpty] at correct
      simpa [SchoofTorsionRing.zero, castCoefficients,
        fromCoefficients_empty] using correct.symm
  · intro equal
    have constantZero : value.constant = 0 := by
      simpa [SchoofTorsionRing.zero] using
        congrArg (fun pair : Pair (Polynomial (ZMod p)) => pair.constant) equal
    have timesYZero : value.timesY = 0 := by
      simpa [SchoofTorsionRing.zero] using
        congrArg (fun pair : Pair (Polynomial (ZMod p)) => pair.timesY) equal
    constructor
    · change canonicalCoefficients p value.constant = []
      rw [constantZero]
      exact canonicalCoefficients_zero p
    · change canonicalCoefficients p value.timesY = []
      rw [timesYZero]
      exact canonicalCoefficients_zero p

theorem canonicalPair_length_le (p d : Nat)
    (value : Pair (Polynomial (ZMod p)))
    (constantBound : value.constant.natDegree + 1 ≤ d)
    (timesYBound : value.timesY.natDegree + 1 ≤ d) :
    (canonicalPair p value).constant.length ≤ d ∧
      (canonicalPair p value).timesY.length ≤ d := by
  exact ⟨(canonicalCoefficients_length_le p value.constant).trans constantBound,
    (canonicalCoefficients_length_le p value.timesY).trans timesYBound⟩

noncomputable def monicInitial (p : Nat)
    (q : Polynomial (ZMod p)) : List Int :=
  (integerCoefficients p q).dropLast

theorem integerCoefficients_getLast_monic (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) (monic : q.Monic)
    (nonempty : integerCoefficients p q ≠ []) :
    (integerCoefficients p q).getLast nonempty = 1 := by
  have indexFits : q.natDegree < (integerCoefficients p q).length := by
    rw [integerCoefficients_length]
    omega
  have atDegree : (integerCoefficients p q)[q.natDegree]'indexFits = 1 := by
    simp only [integerCoefficients]
    simp only [List.getElem_map, fieldCoefficients, List.getElem_ofFn]
    simp [monic.coeff_natDegree, ZMod.val_one]
  simpa [List.getLast_eq_getElem, integerCoefficients_length] using atDegree

theorem monicInitial_length (p : Nat)
    (q : Polynomial (ZMod p)) :
    (monicInitial p q).length = q.natDegree := by
  simp [monicInitial, integerCoefficients_length]

theorem monicInitial_append_one (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) (monic : q.Monic) :
    monicInitial p q ++ [1] = integerCoefficients p q := by
  have nonempty : integerCoefficients p q ≠ [] := by
    intro empty
    have length := integerCoefficients_length p q
    rw [empty] at length
    simp at length
  have last := integerCoefficients_getLast_monic p q monic nonempty
  have decomposition := List.dropLast_append_getLast nonempty
  rw [last] at decomposition
  exact decomposition

theorem monicInitial_correct (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) (monic : q.Monic) :
    fromCoefficients (castCoefficients p (monicInitial p q ++ [1])) = q := by
  rw [monicInitial_append_one p q monic]
  exact integerCoefficients_correct p q

theorem integerCoefficients_reduced (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) :
    ∀ value ∈ integerCoefficients p q, value % (p : Int) = value := by
  intro value member
  obtain ⟨coefficient, _, rfl⟩ := List.mem_map.mp
    (by simpa only [integerCoefficients] using member)
  have nonnegative : 0 ≤ (coefficient.val : Int) := by omega
  have below : (coefficient.val : Int) < (p : Int) := by
    exact_mod_cast ZMod.val_lt coefficient
  exact Int.emod_eq_of_lt nonnegative below

theorem trimIntegerHighZeros_append_one (values : List Int) :
    trimIntegerHighZeros (values ++ [1]) = values ++ [1] := by
  induction values with
  | nil => simp [trimIntegerHighZeros]
  | cons head tail ih =>
      simp [trimIntegerHighZeros, ih]

theorem monicInitial_canonical (p : Nat) [Fact (Nat.Prime p)]
    (q : Polynomial (ZMod p)) (monic : q.Monic) :
    normalizeFieldArray p (monicInitial p q ++ [1]) =
      monicInitial p q ++ [1] := by
  rw [monicInitial_append_one p q monic]
  have trimmed : trimIntegerHighZeros (integerCoefficients p q) =
      integerCoefficients p q := by
    rw [← monicInitial_append_one p q monic]
    exact trimIntegerHighZeros_append_one _
  have canonical := normalizeFieldArray_trim_of_reduced p
    (integerCoefficients p q) (integerCoefficients_reduced p q)
  rwa [trimmed] at canonical

end Cryptopals.SEAElkiesArrayReification
