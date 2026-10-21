import SchoofSplitTermination
import SchoofInverseBridge

/-! Complete modeled quadratic-component decisions with the host's exact
    extended-Euclid postconditions in the unit branch. -/
namespace Cryptopals.SchoofCheckedDecision

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofSplitTermination

/-- A source-shaped inverse succeeds at both literal Python/C# checks. -/
def CheckedInverse (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int) : Prop :=
  ∃ finalC lead inverseLead,
    manualInverseInt p lead = some inverseLead ∧
    let scaled := multiplyIntegerLoops p finalC [inverseLead]
    let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
    let product := multiplyIntegerLoops p value result
    let check := sourceDivisionResult p initial product 1 1 (by simp)
    check.2 = [1] ∧
      sourceIntegerAdd p
        (multiplyIntegerLoops p check.1 (initial ++ [1])) check.2 = product

theorem checkedInverse_of_unit (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value)
    (unit : sourceMonicGcd p value (initial ++ [1]) = [1]) :
    CheckedInverse p initial value := by
  exact SchoofInverseBridge.source_inverse_mod_checked p initial value
    positive parentCanonical valueCanonical unit

/-- The successful literal remainder check entails a polynomial Bézout
    identity, independently of how the source inverse was obtained. -/
theorem checkedInverse_bezout (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int) (checked : CheckedInverse p initial value) :
    ∃ inverse quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value) * inverse =
        fromCoefficients (castCoefficients p (initial ++ [1])) * quotient + 1 := by
  obtain ⟨finalC, lead, inverseLead, _, checkOne, _⟩ := checked
  let inverse := (sourceDivisionResult p initial
    (multiplyIntegerLoops p finalC [inverseLead]) 1 1 (by simp)).2
  let product := multiplyIntegerLoops p value inverse
  let check := sourceDivisionResult p initial product 1 1 (by simp)
  exact ⟨fromCoefficients (castCoefficients p inverse),
    fromCoefficients (castCoefficients p check.1),
    sourceDivisionResult_inverse_certificate p initial value inverse
      1 1 (by simp) checkOne⟩

/-- The derivative check performed before entering the odd torsion ring
    supplies the squarefreeness used by all later component decisions. -/
theorem checkedDerivative_implies_squarefree (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int)
    (checked : CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))) :
    Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))) := by
  obtain ⟨inverse, quotient, identity⟩ := checkedInverse_bezout p initial
    (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) checked
  rw [normalizeFieldArray_polynomial, integerDerivative_correct] at identity
  exact SchoofComponentSplit.derivative_bezout_squarefree
    (fromCoefficients (castCoefficients p (initial ++ [1])))
    inverse quotient identity

/-- No modeled Python quadratic-component unit decision can fail a later
    inverse guard. Every reduced pair is zero, successfully invertible at
    its norm, or admits a rank-decreasing, root-covering split. -/
theorem python_checked_quadratic_decision (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentSquarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length) :
    (u = [] ∧ v = []) ∨
      CheckedInverse p initial (pythonReducedNorm p initial 1 1 u v f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  have monic :
      (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic := by
    simpa [normalized_polynomial_is_scaled] using
      (normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)).monic
  rcases pythonQuadraticPair_decision p initial u v f
      parentCanonical uCanonical vCanonical monic parentSquarefree
      uBound vBound with zero | unit | split
  · exact Or.inl zero
  · exact Or.inr (Or.inl (checkedInverse_of_unit p initial
      (pythonReducedNorm p initial 1 1 u v f)
      positive parentCanonical
      (pythonReducedNorm_canonical p initial u v f 1 1) unit))
  · exact Or.inr (Or.inr split)

/-- The independently modeled C# quadratic-component decision has the
    same exhaustive checked outcomes. -/
theorem csharp_checked_quadratic_decision (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentSquarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length) :
    (u = [] ∧ v = []) ∨
      CheckedInverse p initial (csharpReducedNorm p initial 1 1 u v f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  have monic :
      (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic := by
    simpa [normalized_polynomial_is_scaled] using
      (normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)).monic
  rcases csharpQuadraticPair_decision p initial u v f
      parentCanonical uCanonical vCanonical monic parentSquarefree
      uBound vBound with zero | unit | split
  · exact Or.inl zero
  · exact Or.inr (Or.inl (checkedInverse_of_unit p initial
      (csharpReducedNorm p initial 1 1 u v f)
      positive parentCanonical
      (csharpReducedNorm_canonical p initial u v f 1 1) unit))
  · exact Or.inr (Or.inr split)

/-- A linear sign component has no nonzero zero-norm terminal branch: with
    its `y` coordinate already projected away, such a branch would be a
    nonzero square-zero residue in a squarefree polynomial quotient. -/
theorem checked_linear_decision (p : Nat) [Fact (Nat.Prime p)]
    (initial u f norm : List Int) (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (normCanonical : normalizeFieldArray p norm = norm)
    (squarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length)
    (normBound : norm.length ≤ initial.length)
    (normMeaning : fromCoefficients (castCoefficients p norm) =
      ((fromCoefficients (castCoefficients p u)) ^ 2) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1]))) :
    u = [] ∨ CheckedInverse p initial norm ∨
      Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])),
          some yRoot⟩) := by
  let parent := fromCoefficients (castCoefficients p (initial ++ [1]))
  have monic : parent.Monic := by
    simpa [parent, normalized_polynomial_is_scaled] using
      (normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)).monic
  have degree : parent.natDegree = initial.length := by
    simpa [parent, normalized_polynomial_is_scaled] using
      (normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)).natDegree_eq
  have normShort : norm.length < (initial ++ [1]).length := by
    simp only [List.length_append, List.length_singleton]
    omega
  rcases sourceGcdBranch_trichotomy p
      (fromCoefficients (castCoefficients p f)) norm (initial ++ [1])
      (some yRoot) parentCanonical normCanonical monic normShort with
    unit | split | normZero
  · exact Or.inr (Or.inl (checkedInverse_of_unit p initial norm
      positive parentCanonical normCanonical unit))
  · exact Or.inr (Or.inr split)
  · left
    have squareZero :
        (fromCoefficients (castCoefficients p u)) ^ 2 %ₘ parent = 0 := by
      rw [normZero] at normMeaning
      simpa [parent, castCoefficients, fromCoefficients_empty] using
        normMeaning.symm
    have reduced : fromCoefficients (castCoefficients p u) = 0 ∨
        (fromCoefficients (castCoefficients p u)).natDegree <
          parent.natDegree := by
      rw [degree]
      exact reduced_integer_array_degree p u initial.length uBound
    have polynomialZero := SchoofComponentSplit.reduced_square_zero_implies_zero
      parent (fromCoefficients (castCoefficients p u)) monic squarefree
      reduced squareZero
    have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p u).2
      polynomialZero
    rwa [uCanonical] at empty

/-- Python's linear sign component runs the same complete checked decision
    after its source-shaped norm reducer. -/
theorem python_checked_linear_decision (p : Nat) [Fact (Nat.Prime p)]
    (initial u f : List Int) (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (squarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length) :
    u = [] ∨
      CheckedInverse p initial (pythonReducedNorm p initial 1 1 u [] f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])),
            some yRoot⟩) := by
  apply checked_linear_decision p initial u f
    (pythonReducedNorm p initial 1 1 u [] f) yRoot positive
    parentCanonical uCanonical
    (pythonReducedNorm_canonical p initial u [] f 1 1)
    squarefree uBound
    (by
      have short := pythonReducedNorm_short p initial u [] f 1 1
      simp only [List.length_append, List.length_singleton] at short
      omega)
  rw [pythonReducedNorm_correct p initial u [] f 1 1 (by simp),
    integerNorm_correct]
  simp [normalized_polynomial_is_scaled, castCoefficients,
    fromCoefficients_empty]

/-- C#'s independently modeled linear sign component has identical
    checked outcomes. -/
theorem csharp_checked_linear_decision (p : Nat) [Fact (Nat.Prime p)]
    (initial u f : List Int) (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (squarefree : Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length) :
    u = [] ∨
      CheckedInverse p initial (csharpReducedNorm p initial 1 1 u [] f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])),
            some yRoot⟩) := by
  apply checked_linear_decision p initial u f
    (csharpReducedNorm p initial 1 1 u [] f) yRoot positive
    parentCanonical uCanonical
    (csharpReducedNorm_canonical p initial u [] f 1 1)
    squarefree uBound
    (by
      have short := csharpReducedNorm_short p initial u [] f 1 1
      simp only [List.length_append, List.length_singleton] at short
      omega)
  rw [csharpReducedNorm_correct p initial u [] f 1 1 (by simp),
    integerNorm_correct]
  simp [normalized_polynomial_is_scaled, castCoefficients,
    fromCoefficients_empty]

/-- The Python quadratic decision now depends on the actual checked
    derivative result, rather than an unexplained squarefreeness premise. -/
theorem python_checked_quadratic_of_derivative (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length)
    (derivativeChecked : CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))) :
    (u = [] ∧ v = []) ∨
      CheckedInverse p initial (pythonReducedNorm p initial 1 1 u v f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) :=
  python_checked_quadratic_decision p initial u v f positive
    parentCanonical uCanonical vCanonical
    (checkedDerivative_implies_squarefree p initial derivativeChecked)
    uBound vBound

theorem csharp_checked_quadratic_of_derivative (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length)
    (derivativeChecked : CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))) :
    (u = [] ∧ v = []) ∨
      CheckedInverse p initial (csharpReducedNorm p initial 1 1 u v f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) :=
  csharp_checked_quadratic_decision p initial u v f positive
    parentCanonical uCanonical vCanonical
    (checkedDerivative_implies_squarefree p initial derivativeChecked)
    uBound vBound

/-- The same checked derivative result covers both sign-child controllers. -/
theorem python_checked_linear_of_derivative (p : Nat)
    [Fact (Nat.Prime p)] (initial u f : List Int)
    (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (uBound : u.length ≤ initial.length)
    (derivativeChecked : CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))) :
    u = [] ∨
      CheckedInverse p initial (pythonReducedNorm p initial 1 1 u [] f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])),
            some yRoot⟩) :=
  python_checked_linear_decision p initial u f yRoot positive
    parentCanonical uCanonical
    (checkedDerivative_implies_squarefree p initial derivativeChecked) uBound

theorem csharp_checked_linear_of_derivative (p : Nat)
    [Fact (Nat.Prime p)] (initial u f : List Int)
    (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (uBound : u.length ≤ initial.length)
    (derivativeChecked : CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))) :
    u = [] ∨
      CheckedInverse p initial (csharpReducedNorm p initial 1 1 u [] f) ∨
        Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])),
            some yRoot⟩) :=
  csharp_checked_linear_decision p initial u f yRoot positive
    parentCanonical uCanonical
    (checkedDerivative_implies_squarefree p initial derivativeChecked) uBound

end Cryptopals.SchoofCheckedDecision
