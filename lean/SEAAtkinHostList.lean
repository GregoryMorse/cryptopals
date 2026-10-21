import SEAAtkinComposition
import SchoofTorsionRing

set_option autoImplicit false

/-! Low-first coefficient-list refinement for the Atkin composition loop.
The host scans the coefficient array backward. Its polynomial operations
reuse the Schoof list algebra; reduction is exposed as one explicit contract
that can be discharged separately for each concrete backend. -/
namespace Cryptopals.SEAAtkinHostList

open Polynomial

private def step {F : Type*} [CommRing F]
    (reduce : List F → List F) (value accumulator : List F)
    (coefficient : F) : List F :=
  reduce (SchoofTorsionRing.addCoefficientLists
    (SchoofTorsionRing.multiplyCoefficientLists accumulator value)
    [coefficient])

def composeList {F : Type*} [CommRing F]
    (reduce : List F → List F) (value : List F) : List F → List F
  | [] => []
  | coefficient :: tail =>
      step reduce value (composeList reduce value tail) coefficient

theorem compose_list_eq_reverse_foldl {F : Type*} [CommRing F]
    (reduce : List F → List F) (value coefficients : List F) :
    composeList reduce value coefficients =
      coefficients.reverse.foldl (step reduce value) [] := by
  induction coefficients with
  | nil => rfl
  | cons coefficient tail ih =>
      simp only [composeList, List.reverse_cons, List.foldl_append,
        List.foldl_cons, List.foldl_nil]
      rw [ih]

private def stepDouble {F : Type*} [CommRing F]
    (reduce : List F → List F) (value accumulator : List F)
    (coefficient : F) : List F :=
  reduce (SchoofTorsionRing.addCoefficientLists
    (reduce (SchoofTorsionRing.multiplyCoefficientLists accumulator value))
    [coefficient])

/-- Python's quotient API reduces once in `mul` and again in `add`. -/
def composeListDouble {F : Type*} [CommRing F]
    (reduce : List F → List F) (value : List F) : List F → List F
  | [] => []
  | coefficient :: tail =>
      stepDouble reduce value (composeListDouble reduce value tail) coefficient

theorem compose_list_double_eq_reverse_foldl {F : Type*} [CommRing F]
    (reduce : List F → List F) (value coefficients : List F) :
    composeListDouble reduce value coefficients =
      coefficients.reverse.foldl (stepDouble reduce value) [] := by
  induction coefficients with
  | nil => rfl
  | cons coefficient tail ih =>
      simp only [composeListDouble, List.reverse_cons, List.foldl_append,
        List.foldl_cons, List.foldl_nil]
      rw [ih]

theorem from_coefficients_eq_schoof {F : Type*} [CommRing F]
    (coefficients : List F) :
    SEAAtkinComposition.fromCoefficients coefficients =
      SchoofTorsionRing.fromCoefficients coefficients := by
  induction coefficients with
  | nil => simp [SEAAtkinComposition.fromCoefficients,
      SchoofTorsionRing.fromCoefficients_empty]
  | cons coefficient tail ih =>
      rw [SEAAtkinComposition.fromCoefficients,
        SchoofTorsionRing.fromCoefficients_cons, ih]

theorem compose_list_refines_reduced {F : Type*} [CommRing F]
    (fiber : F[X]) (reduce : List F → List F) (value coefficients : List F)
    (reduceCorrect : ∀ cells : List F,
      SchoofTorsionRing.fromCoefficients (reduce cells) =
        (SchoofTorsionRing.fromCoefficients cells) %ₘ fiber) :
    SchoofTorsionRing.fromCoefficients (composeList reduce value coefficients) =
      SEAAtkinComposition.composeReduced fiber
        (SchoofTorsionRing.fromCoefficients value) coefficients := by
  induction coefficients with
  | nil => simp [composeList, SEAAtkinComposition.composeReduced,
      SchoofTorsionRing.fromCoefficients_empty]
  | cons coefficient tail ih =>
      rw [composeList, step, reduceCorrect,
        SchoofTorsionRing.fromCoefficients_addCoefficientLists,
        SchoofTorsionRing.fromCoefficients_multiplyCoefficientLists,
        ih]
      simp [SchoofTorsionRing.fromCoefficients_cons,
        SchoofTorsionRing.fromCoefficients_empty,
        SEAAtkinComposition.composeReduced]

theorem compose_list_double_refines_reduced {F : Type*} [Field F]
    (fiber : F[X]) (reduce : List F → List F) (value coefficients : List F)
    (monic : fiber.Monic)
    (reduceCorrect : ∀ cells : List F,
      SchoofTorsionRing.fromCoefficients (reduce cells) =
        (SchoofTorsionRing.fromCoefficients cells) %ₘ fiber) :
    SchoofTorsionRing.fromCoefficients
      (composeListDouble reduce value coefficients) =
      SEAAtkinComposition.composeReduced fiber
        (SchoofTorsionRing.fromCoefficients value) coefficients := by
  induction coefficients with
  | nil => simp [composeListDouble, SEAAtkinComposition.composeReduced,
      SchoofTorsionRing.fromCoefficients_empty]
  | cons coefficient tail ih =>
      rw [composeListDouble, stepDouble, reduceCorrect,
        SchoofTorsionRing.fromCoefficients_addCoefficientLists,
        reduceCorrect,
        SchoofTorsionRing.fromCoefficients_multiplyCoefficientLists,
        ih]
      have equivalent :
          fiber ∣ ((SEAAtkinComposition.composeReduced fiber
              (SchoofTorsionRing.fromCoefficients value) tail *
                SchoofTorsionRing.fromCoefficients value) %ₘ fiber +
                SchoofTorsionRing.fromCoefficients [coefficient]) -
            (SEAAtkinComposition.composeReduced fiber
              (SchoofTorsionRing.fromCoefficients value) tail *
                SchoofTorsionRing.fromCoefficients value +
                SchoofTorsionRing.fromCoefficients [coefficient]) := by
        convert dvd_modByMonic_sub
          (SEAAtkinComposition.composeReduced fiber
            (SchoofTorsionRing.fromCoefficients value) tail *
              SchoofTorsionRing.fromCoefficients value) fiber using 1
        ring
      rw [Polynomial.modByMonic_eq_of_dvd_sub monic equivalent]
      simp [SchoofTorsionRing.fromCoefficients_cons,
        SchoofTorsionRing.fromCoefficients_empty,
        SEAAtkinComposition.composeReduced]

theorem compose_list_at_root {F K : Type*} [Field F] [Field K]
    [Algebra F K] (fiber : F[X]) (reduce : List F → List F)
    (value coefficients : List F) (root : K)
    (reduceCorrect : ∀ cells : List F,
      SchoofTorsionRing.fromCoefficients (reduce cells) =
        (SchoofTorsionRing.fromCoefficients cells) %ₘ fiber)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root
      (SchoofTorsionRing.fromCoefficients
        (composeList reduce value coefficients)) =
      aeval
        (aeval root (SchoofTorsionRing.fromCoefficients value))
        (SchoofTorsionRing.fromCoefficients coefficients) := by
  rw [compose_list_refines_reduced fiber reduce value coefficients
    reduceCorrect,
    SEAAtkinComposition.compose_reduced_at_root fiber
      (SchoofTorsionRing.fromCoefficients value) coefficients root rootOfFiber,
    from_coefficients_eq_schoof]

/-- The schoolbook reducer traverses high cells downward, skips zero
leaders, retains the low `degree` cells and trims high zero coefficients.
This is the mathematical coefficient-field version of the Python branch. -/
noncomputable def schoolbookReduce {F : Type*} [Field F] [DecidableEq F]
    (modulusLow values : List F) : List F :=
  SchoofTorsionRing.trimHighZeros
    ((SchoofTorsionRing.arraySweepSkip modulusLow modulusLow.length
      values.length values (le_refl values.length) rfl).take
        modulusLow.length)

theorem schoolbook_reduce_correct {F : Type*} [Field F] [DecidableEq F]
    (fiber : F[X]) (modulusLow values : List F)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (modulusDenotation :
      SchoofTorsionRing.fromCoefficients modulusLow = fiber.eraseLead) :
    SchoofTorsionRing.fromCoefficients
      (schoolbookReduce modulusLow values) =
        (SchoofTorsionRing.fromCoefficients values) %ₘ fiber := by
  rw [schoolbookReduce,
    SchoofTorsionRing.arraySweepSkip_eq]
  exact SchoofTorsionRing.canonicalArrayResult_correct
    fiber modulusLow values monic lowLength modulusDenotation

theorem schoolbook_compose_refines_reduced {F : Type*}
    [Field F] [DecidableEq F]
    (fiber : F[X]) (modulusLow value coefficients : List F)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (modulusDenotation :
      SchoofTorsionRing.fromCoefficients modulusLow = fiber.eraseLead) :
    SchoofTorsionRing.fromCoefficients
      (composeList (schoolbookReduce modulusLow) value coefficients) =
        SEAAtkinComposition.composeReduced fiber
          (SchoofTorsionRing.fromCoefficients value) coefficients := by
  exact compose_list_refines_reduced fiber
    (schoolbookReduce modulusLow) value coefficients
    (fun cells => schoolbook_reduce_correct fiber modulusLow cells
      monic lowLength modulusDenotation)

theorem schoolbook_compose_at_root {F K : Type*}
    [Field F] [DecidableEq F] [Field K] [Algebra F K]
    (fiber : F[X]) (modulusLow value coefficients : List F) (root : K)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (modulusDenotation :
      SchoofTorsionRing.fromCoefficients modulusLow = fiber.eraseLead)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (SchoofTorsionRing.fromCoefficients
      (composeList (schoolbookReduce modulusLow) value coefficients)) =
      aeval (aeval root (SchoofTorsionRing.fromCoefficients value))
        (SchoofTorsionRing.fromCoefficients coefficients) := by
  exact compose_list_at_root fiber (schoolbookReduce modulusLow)
    value coefficients root
    (fun cells => schoolbook_reduce_correct fiber modulusLow cells
      monic lowLength modulusDenotation) rootOfFiber

theorem schoolbook_double_compose_refines_reduced {F : Type*}
    [Field F] [DecidableEq F]
    (fiber : F[X]) (modulusLow value coefficients : List F)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (modulusDenotation :
      SchoofTorsionRing.fromCoefficients modulusLow = fiber.eraseLead) :
    SchoofTorsionRing.fromCoefficients
      (composeListDouble (schoolbookReduce modulusLow) value coefficients) =
        SEAAtkinComposition.composeReduced fiber
          (SchoofTorsionRing.fromCoefficients value) coefficients := by
  exact compose_list_double_refines_reduced fiber
    (schoolbookReduce modulusLow) value coefficients monic
    (fun cells => schoolbook_reduce_correct fiber modulusLow cells
      monic lowLength modulusDenotation)

theorem schoolbook_double_compose_at_root {F K : Type*}
    [Field F] [DecidableEq F] [Field K] [Algebra F K]
    (fiber : F[X]) (modulusLow value coefficients : List F) (root : K)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (modulusDenotation :
      SchoofTorsionRing.fromCoefficients modulusLow = fiber.eraseLead)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (SchoofTorsionRing.fromCoefficients
      (composeListDouble (schoolbookReduce modulusLow) value coefficients)) =
      aeval (aeval root (SchoofTorsionRing.fromCoefficients value))
        (SchoofTorsionRing.fromCoefficients coefficients) := by
  rw [schoolbook_double_compose_refines_reduced fiber modulusLow
    value coefficients monic lowLength modulusDenotation,
    SEAAtkinComposition.compose_reduced_at_root fiber
      (SchoofTorsionRing.fromCoefficients value) coefficients root rootOfFiber,
    from_coefficients_eq_schoof]

end Cryptopals.SEAAtkinHostList
