import Mathlib.Tactic.Ring
import Mathlib.Algebra.Polynomial.Div
import Mathlib.Algebra.Polynomial.OfFn
import Mathlib.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.Basic
import Mathlib.Algebra.QuadraticAlgebra.Basic

/-! The Schoof hosts represent a torsion-ring value as `u(x) + v(x)y` with
    `y² = x³ + ax + b`. This file checks the quadratic multiplication before
    quotienting the polynomial coefficients by a division polynomial. The
    coefficient ring may contain zero divisors, as the quotient usually does. -/
namespace Cryptopals.SchoofTorsionRing

structure Pair (R : Type*) where
  constant : R
  timesY : R

@[ext]
theorem Pair.ext {R : Type*} {left right : Pair R}
    (constant_eq : left.constant = right.constant)
    (timesY_eq : left.timesY = right.timesY) : left = right := by
  cases left
  cases right
  cases constant_eq
  cases timesY_eq
  rfl

variable {R : Type*} [CommRing R]

def zero : Pair R := ⟨0, 0⟩
def one : Pair R := ⟨1, 0⟩
def ySymbol : Pair R := ⟨0, 1⟩
def constant (value : R) : Pair R := ⟨value, 0⟩
def add (left right : Pair R) : Pair R :=
  ⟨left.constant + right.constant, left.timesY + right.timesY⟩
def neg (value : Pair R) : Pair R :=
  ⟨-value.constant, -value.timesY⟩
def mul (f : R) (left right : Pair R) : Pair R :=
  ⟨left.constant * right.constant + f * left.timesY * right.timesY,
    left.constant * right.timesY + left.timesY * right.constant⟩

theorem mul_comm (f : R) (left right : Pair R) :
    mul f left right = mul f right left := by
  cases left with | mk lc ly =>
    cases right with | mk rc ry =>
      apply Pair.ext <;> simp [mul] <;> ring

theorem mul_assoc (f : R) (a b c : Pair R) :
    mul f (mul f a b) c = mul f a (mul f b c) := by
  cases a with | mk ac ay =>
    cases b with | mk bc bY =>
      cases c with | mk cc cy =>
        apply Pair.ext <;> simp [mul] <;> ring

theorem one_mul (f : R) (value : Pair R) : mul f one value = value := by
  cases value with | mk c y =>
    apply Pair.ext <;> simp [mul, one]

theorem mul_one (f : R) (value : Pair R) : mul f value one = value := by
  rw [mul_comm, one_mul]

theorem mul_add (f : R) (a b c : Pair R) :
    mul f a (add b c) = add (mul f a b) (mul f a c) := by
  cases a with | mk ac ay =>
    cases b with | mk bc bY =>
      cases c with | mk cc cy =>
        apply Pair.ext <;> simp [mul, add] <;> ring

theorem y_square (f : R) :
    mul f (ySymbol : Pair R) ySymbol = constant f := by
  apply Pair.ext <;> simp [mul, ySymbol, constant]

def evaluate (y : R) (value : Pair R) : R :=
  value.constant + value.timesY * y

theorem evaluate_add (y : R) (a b : Pair R) :
    evaluate y (add a b) = evaluate y a + evaluate y b := by
  simp [evaluate, add]
  ring

theorem evaluate_mul (f y : R) (curveEquation : y * y = f)
    (a b : Pair R) :
    evaluate y (mul f a b) = evaluate y a * evaluate y b := by
  rw [← curveEquation]
  simp [evaluate, mul]
  ring

def power (f : R) (value : Pair R) : Nat → Pair R
  | 0 => one
  | n + 1 => mul f (power f value n) value

theorem evaluate_power (f y : R) (curveEquation : y * y = f)
    (value : Pair R) (exponent : Nat) :
    evaluate y (power f value exponent) = (evaluate y value) ^ exponent := by
  induction exponent with
  | zero => simp [power, one, evaluate]
  | succ n ih =>
      rw [power, evaluate_mul f y curveEquation, ih, pow_succ]

/-- The host's two-coefficient representation is the standard quadratic
    algebra with generator relation `y² = f`. -/
def toQuadratic (f : R) (value : Pair R) : QuadraticAlgebra R f 0 :=
  ⟨value.constant, value.timesY⟩

theorem toQuadratic_zero (f : R) :
    toQuadratic f zero = 0 := by
  rfl

theorem toQuadratic_one (f : R) :
    toQuadratic f one = 1 := by
  rfl

theorem toQuadratic_add (f : R) (left right : Pair R) :
    toQuadratic f (add left right) =
      toQuadratic f left + toQuadratic f right := by
  rfl

theorem toQuadratic_neg (f : R) (value : Pair R) :
    toQuadratic f (neg value) = -toQuadratic f value := by
  rfl

theorem toQuadratic_mul (f : R) (left right : Pair R) :
    toQuadratic f (mul f left right) =
      toQuadratic f left * toQuadratic f right := by
  apply QuadraticAlgebra.ext <;>
    simp [toQuadratic, mul]

theorem toQuadratic_injective (f : R) :
    Function.Injective (toQuadratic f) := by
  intro left right equal
  apply Pair.ext
  · exact congrArg QuadraticAlgebra.re equal
  · exact congrArg QuadraticAlgebra.im equal

theorem toQuadratic_surjective (f : R) :
    Function.Surjective (toQuadratic f) := by
  intro value
  exact ⟨⟨value.re, value.im⟩, rfl⟩

/-- Every chosen square root of `f` induces a ring homomorphism from the
    quadratic algebra to the coefficient ring. This is the pointwise
    specialization used when a torsion component is split by a root. -/
def quadraticEvaluationHom (f y : R) (curveEquation : y * y = f) :
    QuadraticAlgebra R f 0 →+* R :=
  (QuadraticAlgebra.lift ⟨y, by simpa using curveEquation⟩).toRingHom

theorem quadraticEvaluationHom_pair (f y : R)
    (curveEquation : y * y = f) (value : Pair R) :
    quadraticEvaluationHom f y curveEquation (toQuadratic f value) =
      evaluate y value := by
  simp [quadraticEvaluationHom, toQuadratic, evaluate,
    QuadraticAlgebra.lift]

section PolynomialQuotient

open Polynomial

noncomputable def reduce (psi value : R[X]) : R[X] := value %ₘ psi

noncomputable def reducePair (psi : R[X]) (value : Pair R[X]) : Pair R[X] :=
  ⟨reduce psi value.constant, reduce psi value.timesY⟩

def evaluateAt (x y : R) (value : Pair R[X]) : R :=
  (value.constant).eval x + (value.timesY).eval x * y

theorem reduce_evaluate (psi value : R[X]) (x : R)
    (root : psi.eval x = 0) : (reduce psi value).eval x = value.eval x := by
  simp [reduce, modByMonic_eq_sub_mul_div, eval_sub, eval_mul, root]

/-! A high-coefficient elimination step corresponding to one pass of the
    descending loops in the two hosts. They retain stale high cells until the
    final slice; this polynomial representation zeroes them immediately. -/
noncomputable def eliminateAt (psi : R[X]) (degree index : Nat)
    (value : R[X]) : R[X] :=
  value - C (value.coeff index) * X ^ (index - degree) * psi

theorem eliminateAt_evaluate (psi : R[X]) (degree index : Nat)
    (value : R[X]) (x : R) (root : psi.eval x = 0) :
    (eliminateAt psi degree index value).eval x = value.eval x := by
  simp [eliminateAt, eval_sub, eval_mul, root]

theorem eliminateAt_clears_coefficient (psi : R[X]) (degree index : Nat)
    (value : R[X]) (monic : psi.Monic)
    (degree_eq : psi.natDegree = degree) (inRange : degree ≤ index) :
    (eliminateAt psi degree index value).coeff index = 0 := by
  have term :
      (C (value.coeff index) * X ^ (index - degree) * psi).coeff index =
        value.coeff index := by
    rw [show C (value.coeff index) * X ^ (index - degree) * psi =
      C (value.coeff index) * (psi * X ^ (index - degree)) by ring]
    rw [coeff_C_mul, coeff_mul_X_pow', ite_eq_left (Nat.sub_le index degree)]
    have back : index - (index - degree) = degree := by omega
    rw [back, ← degree_eq, monic.coeff_natDegree]
    simp
  simp [eliminateAt, coeff_sub, term]

theorem eliminateAt_preserves_higher (psi : R[X]) (degree index higher : Nat)
    (value : R[X]) (degree_eq : psi.natDegree = degree)
    (above : index < higher) (inRange : degree ≤ index) :
    (eliminateAt psi degree index value).coeff higher = value.coeff higher := by
  have term :
      (C (value.coeff index) * X ^ (index - degree) * psi).coeff higher = 0 := by
    rw [show C (value.coeff index) * X ^ (index - degree) * psi =
      C (value.coeff index) * (psi * X ^ (index - degree)) by ring]
    rw [coeff_C_mul, coeff_mul_X_pow']
    split_ifs with shifted
    · have beyond : psi.natDegree < higher - (index - degree) := by
        rw [degree_eq]
        omega
      rw [coeff_eq_zero_of_natDegree_lt beyond, mul_zero]
    · simp
  simp [eliminateAt, coeff_sub, term]

/-! The hosts update only the lower coefficients of the normalized monic
    modulus and leave the selected high cell stale until the final slice. -/
noncomputable def hostEliminateAt (psi : R[X]) (degree index : Nat)
    (value : R[X]) : R[X] :=
  value - C (value.coeff index) * X ^ (index - degree) * psi.eraseLead

theorem eliminateAt_eq_hostEliminateAt_sub_lead (psi : R[X])
    (degree index : Nat) (value : R[X]) (monic : psi.Monic)
    (degree_eq : psi.natDegree = degree) (inRange : degree ≤ index) :
    eliminateAt psi degree index value =
      hostEliminateAt psi degree index value - C (value.coeff index) * X ^ index := by
  have modulus : psi = psi.eraseLead + X ^ degree := by
    have h := psi.eraseLead_add_C_mul_X_pow
    simpa [monic.leadingCoeff, degree_eq] using h.symm
  have exponents : X ^ (index - degree) * (X : R[X]) ^ degree = X ^ index := by
    rw [← pow_add, Nat.sub_add_cancel inRange]
  unfold eliminateAt hostEliminateAt
  nth_rewrite 1 [modulus]
  rw [← exponents]
  ring

theorem hostEliminateAt_agrees_below (psi : R[X])
    (degree index lower : Nat) (value : R[X]) (monic : psi.Monic)
    (degree_eq : psi.natDegree = degree) (inRange : degree ≤ index)
    (below : lower < index) :
    (hostEliminateAt psi degree index value).coeff lower =
      (eliminateAt psi degree index value).coeff lower := by
  rw [eliminateAt_eq_hostEliminateAt_sub_lead psi degree index value
    monic degree_eq inRange]
  simp [coeff_sub, ne_of_lt below]

noncomputable def sweep (psi : R[X]) (degree : Nat) : Nat → R[X] → R[X]
  | 0, value => value
  | index + 1, value =>
      sweep psi degree index
        (if degree ≤ index then eliminateAt psi degree index value else value)

noncomputable def hostSweep (psi : R[X]) (degree : Nat) : Nat → R[X] → R[X]
  | 0, value => value
  | index + 1, value =>
      hostSweep psi degree index
        (if degree ≤ index then hostEliminateAt psi degree index value else value)

theorem sweep_noop (psi : R[X]) (degree count : Nat) (value : R[X])
    (stopped : count ≤ degree) : sweep psi degree count value = value := by
  induction count generalizing value with
  | zero => rfl
  | succ index ih =>
      have skip : ¬degree ≤ index := by omega
      simp only [sweep, ite_eq_right skip]
      exact ih value (by omega)

theorem hostSweep_noop (psi : R[X]) (degree count : Nat) (value : R[X])
    (stopped : count ≤ degree) : hostSweep psi degree count value = value := by
  induction count generalizing value with
  | zero => rfl
  | succ index ih =>
      have skip : ¬degree ≤ index := by omega
      simp only [hostSweep, ite_eq_right skip]
      exact ih value (by omega)

theorem host_and_ideal_step_agree_below (psi : R[X])
    (degree index lower : Nat) (hostValue idealValue : R[X])
    (monic : psi.Monic) (degree_eq : psi.natDegree = degree)
    (inRange : degree ≤ index) (below : lower < index)
    (agree : ∀ position ≤ index,
      hostValue.coeff position = idealValue.coeff position) :
    (hostEliminateAt psi degree index hostValue).coeff lower =
      (eliminateAt psi degree index idealValue).coeff lower := by
  rw [hostEliminateAt_agrees_below psi degree index lower hostValue
    monic degree_eq inRange below]
  simp only [eliminateAt, coeff_sub]
  rw [agree lower (by omega), agree index (le_refl index)]

theorem hostSweep_agrees_below_degree (psi : R[X]) (degree count : Nat)
    (hostValue idealValue : R[X]) (monic : psi.Monic)
    (degree_eq : psi.natDegree = degree) (enough : degree ≤ count)
    (agree : ∀ position < count,
      hostValue.coeff position = idealValue.coeff position) :
    ∀ position < degree,
      (hostSweep psi degree count hostValue).coeff position =
        (sweep psi degree count idealValue).coeff position := by
  induction count generalizing hostValue idealValue with
  | zero => intro position below; omega
  | succ index ih =>
      by_cases atBoundary : degree = index + 1
      · intro position below
        rw [hostSweep_noop psi degree (index + 1) hostValue (by omega),
          sweep_noop psi degree (index + 1) idealValue (by omega)]
        exact agree position (by omega)
      · have step : degree ≤ index := by omega
        intro position below
        rw [hostSweep, sweep, ite_eq_left step, ite_eq_left step]
        apply ih _ _ (by omega) ?_ position below
        intro earlier earlierBound
        exact host_and_ideal_step_agree_below psi degree index earlier
          hostValue idealValue monic degree_eq step earlierBound
          (fun p hp => agree p (by omega))

theorem eliminateAt_same_remainder (psi : R[X]) (degree index : Nat)
    (value : R[X]) (monic : psi.Monic) :
    (eliminateAt psi degree index value) %ₘ psi = value %ₘ psi := by
  apply modByMonic_eq_of_dvd_sub monic
  refine ⟨-(C (value.coeff index) * X ^ (index - degree)), ?_⟩
  simp [eliminateAt]
  ring

theorem sweep_evaluate (psi : R[X]) (degree count : Nat)
    (value : R[X]) (x : R) (root : psi.eval x = 0) :
    (sweep psi degree count value).eval x = value.eval x := by
  induction count generalizing value with
  | zero => rfl
  | succ index ih =>
      simp only [sweep]
      split_ifs with step
      · rw [ih, eliminateAt_evaluate psi degree index value x root]
      · exact ih value

theorem sweep_same_remainder (psi : R[X]) (degree count : Nat)
    (value : R[X]) (monic : psi.Monic) :
    (sweep psi degree count value) %ₘ psi = value %ₘ psi := by
  induction count generalizing value with
  | zero => rfl
  | succ index ih =>
      simp only [sweep]
      split_ifs with step
      · rw [ih, eliminateAt_same_remainder psi degree index value monic]
      · exact ih value

theorem sweep_preserves_above (psi : R[X]) (degree count higher : Nat)
    (value : R[X]) (degree_eq : psi.natDegree = degree)
    (outside : count ≤ higher) :
    (sweep psi degree count value).coeff higher = value.coeff higher := by
  induction count generalizing value with
  | zero => rfl
  | succ index ih =>
      simp only [sweep]
      split_ifs with step
      · rw [ih _ (by omega),
          eliminateAt_preserves_higher psi degree index higher value degree_eq
            (by omega) step]
      · exact ih value (by omega)

theorem sweep_clears_range (psi : R[X]) (degree count : Nat)
    (value : R[X]) (monic : psi.Monic)
    (degree_eq : psi.natDegree = degree) (position : Nat)
    (inRange : degree ≤ position) (belowCount : position < count) :
    (sweep psi degree count value).coeff position = 0 := by
  induction count generalizing value with
  | zero => omega
  | succ index ih =>
      simp only [sweep]
      by_cases last : position = index
      · subst position
        have step : degree ≤ index := by omega
        rw [ite_eq_left step,
          sweep_preserves_above psi degree index index
            (eliminateAt psi degree index value) degree_eq (le_refl index)]
        exact eliminateAt_clears_coefficient psi degree index value monic degree_eq step
      · have smaller : position < index := by omega
        split_ifs <;> exact ih _ smaller

theorem sweep_eq_remainder [Nontrivial R] (psi value : R[X]) (count : Nat)
    (monic : psi.Monic) (fits : value.natDegree < count) :
    sweep psi psi.natDegree count value = value %ₘ psi := by
  have bounded : (sweep psi psi.natDegree count value).degree < psi.natDegree := by
    apply (degree_lt_iff_coeff_zero _ _).2
    intro position inRange
    by_cases below : position < count
    · exact sweep_clears_range psi psi.natDegree count value monic rfl
        position inRange below
    · rw [sweep_preserves_above psi psi.natDegree count position value rfl
        (by omega)]
      exact coeff_eq_zero_of_natDegree_lt (lt_of_lt_of_le fits (by omega))
  rw [← sweep_same_remainder psi psi.natDegree count value monic]
  have bounded' : (sweep psi psi.natDegree count value).degree < psi.degree := by
    simpa [degree_eq_natDegree monic.ne_zero] using bounded
  exact (modByMonic_eq_self_iff monic).2 bounded' |>.symm

noncomputable def divisionSweep (psi : R[X]) (degree : Nat) :
    Nat → R[X] → R[X] → R[X] × R[X]
  | 0, remainder, quotient => (quotient, remainder)
  | index + 1, remainder, quotient =>
      if degree ≤ index then
        let lead := remainder.coeff index
        divisionSweep psi degree index
          (eliminateAt psi degree index remainder)
          (quotient + C lead * X ^ (index - degree))
      else divisionSweep psi degree index remainder quotient

theorem divisionSweep_invariant (psi : R[X]) (degree count : Nat)
    (remainder quotient : R[X]) :
    let result := divisionSweep psi degree count remainder quotient
    result.2 + psi * result.1 = remainder + psi * quotient := by
  induction count generalizing remainder quotient with
  | zero => rfl
  | succ index ih =>
      rw [divisionSweep]
      split_ifs with step
      · dsimp only
        rw [ih]
        unfold eliminateAt
        ring
      · exact ih remainder quotient

theorem divisionSweep_remainder (psi : R[X]) (degree count : Nat)
    (remainder quotient : R[X]) :
    (divisionSweep psi degree count remainder quotient).2 =
      sweep psi degree count remainder := by
  induction count generalizing remainder quotient with
  | zero => rfl
  | succ index ih =>
      rw [divisionSweep, sweep]
      split_ifs with step
      · exact ih _ _
      · exact ih remainder quotient

theorem divisionSweep_correct [Nontrivial R] (psi value : R[X])
    (count : Nat) (monic : psi.Monic) (fits : value.natDegree < count) :
    (divisionSweep psi psi.natDegree count value 0).1 = value /ₘ psi ∧
      (divisionSweep psi psi.natDegree count value 0).2 = value %ₘ psi := by
  let result := divisionSweep psi psi.natDegree count value 0
  have remainder : result.2 = value %ₘ psi := by
    rw [show result.2 = sweep psi psi.natDegree count value from
      divisionSweep_remainder psi psi.natDegree count value 0]
    exact sweep_eq_remainder psi value count monic fits
  have invariant := divisionSweep_invariant psi psi.natDegree count value 0
  have decomposition : result.2 + psi * result.1 = value := by
    simpa [result] using invariant
  have short : result.2.degree < psi.degree := by
    rw [remainder]
    exact degree_modByMonic_lt value monic
  have unique := div_modByMonic_unique result.1 result.2 monic
    ⟨decomposition, short⟩
  exact ⟨unique.1.symm, unique.2.symm⟩

/-! The host's final `Take(degree)` / slice is the polynomial formed from the
    low coefficients of its stale-high-cell sweep. -/
noncomputable def hostResult (psi : R[X]) (count : Nat) (value : R[X]) : R[X] :=
  by
    classical
    exact ofFn psi.natDegree
      (fun index => (hostSweep psi psi.natDegree count value).coeff index)

theorem hostResult_eq_remainder [Nontrivial R] (psi value : R[X])
    (count : Nat) (monic : psi.Monic)
    (covered : psi.natDegree ≤ count) (fits : value.natDegree < count) :
    hostResult psi count value = value %ₘ psi := by
  classical
  apply Polynomial.ext
  intro position
  by_cases low : position < psi.natDegree
  · rw [hostResult, ofFn_coeff_eq_val_of_lt _ low]
    rw [hostSweep_agrees_below_degree psi psi.natDegree count value value
      monic rfl covered (by intro p hp; rfl) position low]
    rw [sweep_eq_remainder psi value count monic fits]
  · rw [hostResult, ofFn_coeff_eq_zero_of_ge _ (Nat.le_of_not_gt low)]
    have bound : (value %ₘ psi).degree < psi.natDegree := by
      simpa [degree_eq_natDegree monic.ne_zero] using
        (degree_modByMonic_lt value monic)
    exact ((degree_lt_iff_coeff_zero _ _).1 bound position
      (Nat.le_of_not_gt low)).symm

theorem hostResult_short_eq_remainder [Nontrivial R] (psi value : R[X])
    (count : Nat) (monic : psi.Monic)
    (short : count ≤ psi.natDegree) (fits : value.natDegree < count) :
    hostResult psi count value = value %ₘ psi := by
  classical
  have bounded : value.degree < psi.natDegree := by
    apply (degree_lt_iff_coeff_zero _ _).2
    intro position high
    exact coeff_eq_zero_of_natDegree_lt (lt_of_lt_of_le fits (by omega))
  have self : value %ₘ psi = value :=
    (modByMonic_eq_self_iff monic).2
      (by simpa [degree_eq_natDegree monic.ne_zero] using bounded)
  rw [self]
  apply Polynomial.ext
  intro position
  by_cases low : position < psi.natDegree
  · rw [hostResult, ofFn_coeff_eq_val_of_lt _ low,
      hostSweep_noop psi psi.natDegree count value short]
  · rw [hostResult, ofFn_coeff_eq_zero_of_ge _ (Nat.le_of_not_gt low)]
    exact ((degree_lt_iff_coeff_zero _ _).1 bounded position
      (Nat.le_of_not_gt low)).symm

theorem hostResult_empty_eq_remainder [Nontrivial R] (psi : R[X]) :
    hostResult psi 0 0 = (0 : R[X]) %ₘ psi := by
  classical
  have empty : hostResult psi 0 0 = 0 := by
    apply Polynomial.ext
    intro position
    by_cases low : position < psi.natDegree
    · simp [hostResult, hostSweep, ofFn_coeff_eq_val_of_lt _ low]
    · simp [hostResult, ofFn_coeff_eq_zero_of_ge _ (Nat.le_of_not_gt low)]
  simp [empty]

theorem hostResult_all_spans [Nontrivial R] (psi value : R[X])
    (count : Nat) (monic : psi.Monic)
    (span : (value = 0 ∧ count = 0) ∨ value.natDegree < count) :
    hostResult psi count value = value %ₘ psi := by
  rcases span with ⟨zeroValue, zeroCount⟩ | fits
  · subst value
    subst count
    exact hostResult_empty_eq_remainder psi
  · by_cases covered : psi.natDegree ≤ count
    · exact hostResult_eq_remainder psi value count monic covered fits
    · exact hostResult_short_eq_remainder psi value count monic
        (by omega) fits

noncomputable def fromCoefficients (coefficients : List R) : R[X] := by
  classical
  exact ofFn coefficients.length coefficients.get

theorem fromCoefficients_coeff_in_range (coefficients : List R)
    (index : Nat) (inRange : index < coefficients.length) :
    (fromCoefficients coefficients).coeff index =
      coefficients.get ⟨index, inRange⟩ := by
  classical
  exact ofFn_coeff_eq_val_of_lt coefficients.get inRange

theorem fromCoefficients_coeff_outside (coefficients : List R)
    (index : Nat) (outside : coefficients.length ≤ index) :
    (fromCoefficients coefficients).coeff index = 0 := by
  classical
  exact ofFn_coeff_eq_zero_of_ge coefficients.get outside

theorem fromCoefficients_empty : fromCoefficients ([] : List R) = 0 := by
  classical
  simp [fromCoefficients]

theorem fromCoefficients_natDegree_lt_length (coefficients : List R)
    (positive : 1 ≤ coefficients.length) :
    (fromCoefficients coefficients).natDegree < coefficients.length := by
  classical
  exact ofFn_natDegree_lt positive coefficients.get

theorem fromCoefficients_set (coefficients : List R) (index : Nat)
    (replacement : R) (inRange : index < coefficients.length) :
    fromCoefficients (coefficients.set index replacement) =
      fromCoefficients coefficients +
        C (replacement - coefficients.get ⟨index, inRange⟩) * X ^ index := by
  classical
  apply Polynomial.ext
  intro position
  by_cases within : position < coefficients.length
  · have withinSet : position < (coefficients.set index replacement).length := by
      simpa using within
    rw [fromCoefficients_coeff_in_range _ position withinSet,
      coeff_add, fromCoefficients_coeff_in_range _ position within,
      coeff_C_mul_X_pow]
    by_cases same : position = index
    · subst position
      simp
    · have reverse : index ≠ position := Ne.symm same
      simp [same, reverse]
  · have outside : coefficients.length ≤ position := Nat.le_of_not_gt within
    have outsideSet : (coefficients.set index replacement).length ≤ position := by
      simpa using outside
    rw [fromCoefficients_coeff_outside _ position outsideSet,
      coeff_add, fromCoefficients_coeff_outside _ position outside,
      coeff_C_mul_X_pow]
    have different : position ≠ index := by omega
    simp [different]

def subtractCoefficient (coefficients : List R) (index : Nat)
    (delta : R) (inRange : index < coefficients.length) : List R :=
  coefficients.set index (coefficients.get ⟨index, inRange⟩ - delta)

def addCoefficient (coefficients : List R) (index : Nat)
    (delta : R) (inRange : index < coefficients.length) : List R :=
  coefficients.set index (coefficients.get ⟨index, inRange⟩ + delta)

theorem fromCoefficients_addCoefficient (coefficients : List R)
    (index : Nat) (delta : R) (inRange : index < coefficients.length) :
    fromCoefficients (addCoefficient coefficients index delta inRange) =
      fromCoefficients coefficients + C delta * X ^ index := by
  rw [addCoefficient,
    fromCoefficients_set coefficients index
      (coefficients.get ⟨index, inRange⟩ + delta) inRange]
  simp

theorem fromCoefficients_subtractCoefficient (coefficients : List R)
    (index : Nat) (delta : R) (inRange : index < coefficients.length) :
    fromCoefficients (subtractCoefficient coefficients index delta inRange) =
      fromCoefficients coefficients - C delta * X ^ index := by
  rw [subtractCoefficient,
    fromCoefficients_set coefficients index
      (coefficients.get ⟨index, inRange⟩ - delta) inRange]
  rw [sub_sub_cancel_left]
  rw [map_neg]
  ring

theorem fromCoefficients_cons (head : R) (tail : List R) :
    fromCoefficients (head :: tail) =
      C head + X * fromCoefficients tail := by
  classical
  apply Polynomial.ext
  intro position
  cases position with
  | zero =>
      rw [fromCoefficients_coeff_in_range _ 0 (by simp),
        coeff_add, coeff_C_zero, coeff_X_mul_zero]
      simp
  | succ index =>
      rw [coeff_add, coeff_C, coeff_X_mul]
      by_cases within : index < tail.length
      · have inCons : index + 1 < (head :: tail).length := by simp; omega
        rw [fromCoefficients_coeff_in_range _ _ inCons,
          fromCoefficients_coeff_in_range _ _ within]
        simp
      · have outside : tail.length ≤ index := Nat.le_of_not_gt within
        have outsideCons : (head :: tail).length ≤ index + 1 := by simp; omega
        rw [fromCoefficients_coeff_outside _ _ outsideCons,
          fromCoefficients_coeff_outside _ _ outside]
        simp

theorem fromCoefficients_scale (factor : R) (coefficients : List R) :
    fromCoefficients (coefficients.map fun coefficient => coefficient * factor) =
      fromCoefficients coefficients * C factor := by
  induction coefficients with
  | nil => simp [fromCoefficients_empty]
  | cons coefficient rest ih =>
      rw [List.map_cons, fromCoefficients_cons, fromCoefficients_cons, ih,
        map_mul]
      ring

def addCoefficientLists : List R → List R → List R
  | [], right => right
  | left, [] => left
  | first :: left, second :: right =>
      (first + second) :: addCoefficientLists left right

theorem fromCoefficients_addCoefficientLists (left right : List R) :
    fromCoefficients (addCoefficientLists left right) =
      fromCoefficients left + fromCoefficients right := by
  induction left generalizing right with
  | nil => simp [addCoefficientLists, fromCoefficients_empty]
  | cons first left ih =>
      cases right with
      | nil => simp [addCoefficientLists, fromCoefficients_empty]
      | cons second right =>
          rw [addCoefficientLists, fromCoefficients_cons,
            fromCoefficients_cons, fromCoefficients_cons, ih]
          simp only [map_add]
          ring

def multiplyCoefficientLists : List R → List R → List R
  | [], _ => []
  | first :: left, right =>
      addCoefficientLists
        (right.map (fun coefficient => coefficient * first))
        (0 :: multiplyCoefficientLists left right)

theorem fromCoefficients_multiplyCoefficientLists (left right : List R) :
    fromCoefficients (multiplyCoefficientLists left right) =
      fromCoefficients left * fromCoefficients right := by
  induction left with
  | nil => simp [multiplyCoefficientLists, fromCoefficients_empty]
  | cons first left ih =>
      rw [multiplyCoefficientLists, fromCoefficients_addCoefficientLists,
        fromCoefficients_scale, fromCoefficients_cons, fromCoefficients_cons, ih]
      simp only [map_zero]
      ring

def subtractRow (values coefficients : List R) (start : Nat) (lead : R)
    (fits : start + coefficients.length ≤ values.length) : List R :=
  match coefficients with
  | [] => values
  | coefficient :: rest =>
      let inRange : start < values.length := by simp at fits; omega
      let updated := subtractCoefficient values start (lead * coefficient) inRange
      let remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractCoefficient] at fits ⊢
        omega
      subtractRow updated rest (start + 1) lead remaining

theorem subtractRow_length (values coefficients : List R)
    (start : Nat) (lead : R)
    (fits : start + coefficients.length ≤ values.length) :
    (subtractRow values coefficients start lead fits).length = values.length := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := subtractCoefficient values start (lead * coefficient) inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractCoefficient] at fits ⊢
        omega
      rw [subtractRow]
      change (subtractRow updated rest (start + 1) lead remaining).length = _
      rw [ih updated (start + 1) remaining]
      simp [updated, subtractCoefficient]

/-- A skipped zero-leading row has exactly the same coefficient list as
    executing the row in the prime-field model. -/
theorem subtractRow_zero (values coefficients : List R) (start : Nat)
    (fits : start + coefficients.length ≤ values.length) :
    subtractRow values coefficients start 0 fits = values := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih =>
      let updated := subtractCoefficient values start (0 * coefficient)
        (by simp at fits; omega)
      have unchanged : updated = values := by
        simp [updated, subtractCoefficient]
      rw [subtractRow]
      change subtractRow updated rest (start + 1) 0 _ = values
      simpa only [unchanged] using
        (ih values (start + 1) (by simp at fits; omega))

theorem fromCoefficients_subtractRow (values coefficients : List R)
    (start : Nat) (lead : R)
    (fits : start + coefficients.length ≤ values.length) :
    fromCoefficients (subtractRow values coefficients start lead fits) =
      fromCoefficients values - C lead * X ^ start * fromCoefficients coefficients := by
  induction coefficients generalizing values start with
  | nil => simp [subtractRow, fromCoefficients_empty]
  | cons coefficient rest ih =>
      have inRange : start < values.length := by simp at fits; omega
      let updated := subtractCoefficient values start (lead * coefficient) inRange
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp [updated, subtractCoefficient] at fits ⊢
        omega
      rw [subtractRow]
      change fromCoefficients (subtractRow updated rest (start + 1) lead remaining) = _
      rw [ih updated (start + 1) remaining,
        fromCoefficients_subtractCoefficient values start (lead * coefficient) inRange,
        fromCoefficients_cons, pow_succ]
      simp only [map_mul]
      ring

theorem subtractRow_refines_hostEliminateAt (psi : R[X])
    (degree index : Nat) (values modulusLow : List R)
    (indexInRange : index < values.length)
    (rowFits : index - degree + modulusLow.length ≤ values.length)
    (modulusDenotation : fromCoefficients modulusLow = psi.eraseLead) :
    fromCoefficients
        (subtractRow values modulusLow (index - degree)
          (values.get ⟨index, indexInRange⟩) rowFits) =
      hostEliminateAt psi degree index (fromCoefficients values) := by
  rw [fromCoefficients_subtractRow, modulusDenotation,
    ← fromCoefficients_coeff_in_range values index indexInRange]
  rfl

noncomputable def arraySweep (modulusLow : List R) (degree : Nat) :
    (count : Nat) → (values : List R) →
      (available : count ≤ values.length) →
      (lowLength : modulusLow.length = degree) → List R
  | 0, values, _, _ => values
  | index + 1, values, available, lowLength =>
      if step : degree ≤ index then
        let indexInRange : index < values.length := by omega
        let rowFits : index - degree + modulusLow.length ≤ values.length := by
          rw [lowLength]
          omega
        let updated := subtractRow values modulusLow (index - degree)
          (values.get ⟨index, indexInRange⟩) rowFits
        let nextAvailable : index ≤ updated.length := by
          rw [subtractRow_length]
          omega
        arraySweep modulusLow degree index updated nextAvailable lowLength
      else
        arraySweep modulusLow degree index values (by omega) lowLength

/-- The Python and C# torsion reducers skip a row when its current high
    coefficient is literally zero. -/
noncomputable def arraySweepSkip [DecidableEq R]
    (modulusLow : List R) (degree : Nat) :
    (count : Nat) → (values : List R) →
      (available : count ≤ values.length) →
      (lowLength : modulusLow.length = degree) → List R
  | 0, values, _, _ => values
  | index + 1, values, available, lowLength =>
      if step : degree ≤ index then
        let indexInRange : index < values.length := by omega
        let lead := values.get ⟨index, indexInRange⟩
        if zero : lead = 0 then
          arraySweepSkip modulusLow degree index values (by omega) lowLength
        else
          let rowFits : index - degree + modulusLow.length ≤ values.length := by
            rw [lowLength]
            omega
          let updated := subtractRow values modulusLow (index - degree)
            lead rowFits
          let nextAvailable : index ≤ updated.length := by
            rw [subtractRow_length]
            omega
          arraySweepSkip modulusLow degree index updated nextAvailable lowLength
      else
        arraySweepSkip modulusLow degree index values (by omega) lowLength

theorem arraySweepSkip_eq [DecidableEq R]
    (modulusLow : List R) (degree count : Nat)
    (values : List R) (available : count ≤ values.length)
    (lowLength : modulusLow.length = degree) :
    arraySweepSkip modulusLow degree count values available lowLength =
      arraySweep modulusLow degree count values available lowLength := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      rw [arraySweepSkip, arraySweep]
      split_ifs with step
      · by_cases zero : values.get ⟨index, by omega⟩ = 0
        · simp only [dite_eq_left zero]
          simpa only [zero, subtractRow_zero] using
            (ih values (by omega))
        · simp only [dite_eq_right zero]
          exact ih _ _
      · exact ih values (by omega)

theorem fromCoefficients_arraySweep (psi : R[X]) (modulusLow : List R)
    (degree count : Nat) (values : List R)
    (available : count ≤ values.length)
    (lowLength : modulusLow.length = degree)
    (modulusDenotation : fromCoefficients modulusLow = psi.eraseLead) :
    fromCoefficients (arraySweep modulusLow degree count values available lowLength) =
      hostSweep psi degree count (fromCoefficients values) := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      rw [arraySweep, hostSweep]
      split_ifs with step
      · let indexInRange : index < values.length := by omega
        let rowFits : index - degree + modulusLow.length ≤ values.length := by
          rw [lowLength]
          omega
        let updated := subtractRow values modulusLow (index - degree)
          (values.get ⟨index, indexInRange⟩) rowFits
        let nextAvailable : index ≤ updated.length := by
          rw [subtractRow_length]
          omega
        change fromCoefficients
          (arraySweep modulusLow degree index updated nextAvailable lowLength) = _
        rw [ih updated nextAvailable,
          subtractRow_refines_hostEliminateAt psi degree index values
            modulusLow indexInRange rowFits modulusDenotation]
      · exact ih values (by omega)

theorem fromCoefficients_take [DecidableEq R] (values : List R) (degree : Nat) :
    fromCoefficients (values.take degree) =
      ofFn degree (fun index => (fromCoefficients values).coeff index) := by
  classical
  apply Polynomial.ext
  intro position
  by_cases low : position < degree
  · rw [ofFn_coeff_eq_val_of_lt _ low]
    by_cases within : position < values.length
    · have withinTake : position < (values.take degree).length := by
        simp; omega
      rw [fromCoefficients_coeff_in_range _ position withinTake,
        fromCoefficients_coeff_in_range _ position within]
      simp
    · have outside : values.length ≤ position := Nat.le_of_not_gt within
      have outsideTake : (values.take degree).length ≤ position := by
        simp; omega
      rw [fromCoefficients_coeff_outside _ position outsideTake,
        fromCoefficients_coeff_outside _ position outside]
  · rw [ofFn_coeff_eq_zero_of_ge _ (Nat.le_of_not_gt low)]
    have outsideTake : (values.take degree).length ≤ position := by
      simp; omega
    exact fromCoefficients_coeff_outside _ position outsideTake

theorem fromCoefficients_take_eraseLead [DecidableEq R]
    (values : List R) (degree : Nat)
    (length : values.length = degree + 1)
    (degree_eq : (fromCoefficients values).natDegree = degree) :
    fromCoefficients (values.take degree) =
      (fromCoefficients values).eraseLead := by
  rw [fromCoefficients_take]
  apply Polynomial.ext
  intro position
  by_cases low : position < degree
  · rw [ofFn_coeff_eq_val_of_lt _ low,
      eraseLead_coeff_of_ne position (by omega)]
  · rw [ofFn_coeff_eq_zero_of_ge _ (Nat.le_of_not_gt low)]
    by_cases top : position = degree
    · subst position
      simpa [degree_eq] using
        (eraseLead_coeff_natDegree (f := fromCoefficients values)).symm
    · rw [eraseLead_coeff_of_ne position (by omega)]
      exact (fromCoefficients_coeff_outside values position (by omega)).symm

theorem hostResult_list [Nontrivial R] (psi : R[X])
    (coefficients : List R) (monic : psi.Monic) :
    hostResult psi coefficients.length (fromCoefficients coefficients) =
      fromCoefficients coefficients %ₘ psi := by
  apply hostResult_all_spans psi _ coefficients.length monic
  cases coefficients with
  | nil => left; simp [fromCoefficients_empty]
  | cons head tail =>
      right
      classical
      exact ofFn_natDegree_lt (by simp) (fun index => (head :: tail).get index)

theorem divisionSweep_list [Nontrivial R] (psi : R[X])
    (coefficients : List R) (monic : psi.Monic) :
    let value := fromCoefficients coefficients
    let result := divisionSweep psi psi.natDegree coefficients.length value 0
    result.1 = value /ₘ psi ∧ result.2 = value %ₘ psi := by
  cases coefficients with
  | nil => simp [divisionSweep, fromCoefficients_empty]
  | cons head tail =>
      exact divisionSweep_correct psi (fromCoefficients (head :: tail))
        (head :: tail).length monic
        (by
          classical
          exact ofFn_natDegree_lt (by simp)
            (fun index => (head :: tail).get index))

noncomputable def arrayResult (modulusLow values : List R) : List R :=
  (arraySweep modulusLow modulusLow.length values.length values
    (le_refl values.length) rfl).take modulusLow.length

theorem arrayResult_correct [Nontrivial R] (psi : R[X])
    (modulusLow values : List R) (monic : psi.Monic)
    (lowLength : modulusLow.length = psi.natDegree)
    (modulusDenotation : fromCoefficients modulusLow = psi.eraseLead) :
    fromCoefficients (arrayResult modulusLow values) =
      fromCoefficients values %ₘ psi := by
  classical
  rw [arrayResult, fromCoefficients_take]
  have sweepDenotation := fromCoefficients_arraySweep psi modulusLow
    modulusLow.length values.length values (le_refl values.length) rfl
    modulusDenotation
  simp only [sweepDenotation]
  rw [lowLength]
  change hostResult psi values.length (fromCoefficients values) = _
  exact hostResult_list psi values monic

def trimHighZeros [DecidableEq R] : List R → List R
  | [] => []
  | coefficient :: rest =>
      let trimmed := trimHighZeros rest
      if coefficient = 0 ∧ trimmed = [] then [] else coefficient :: trimmed

theorem fromCoefficients_trimHighZeros [DecidableEq R] (values : List R) :
    fromCoefficients (trimHighZeros values) = fromCoefficients values := by
  induction values with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [trimHighZeros]
      split_ifs with removed
      · obtain ⟨zeroCoefficient, emptyRest⟩ := removed
        have restZero : fromCoefficients rest = 0 := by
          rw [← ih, emptyRest, fromCoefficients_empty]
        simp [zeroCoefficient, fromCoefficients_cons, restZero,
          fromCoefficients_empty]
      · rw [fromCoefficients_cons, fromCoefficients_cons, ih]

noncomputable def canonicalArrayResult [DecidableEq R]
    (modulusLow values : List R) : List R :=
  trimHighZeros (arrayResult modulusLow values)

theorem canonicalArrayResult_correct [Nontrivial R] [DecidableEq R]
    (psi : R[X]) (modulusLow values : List R) (monic : psi.Monic)
    (lowLength : modulusLow.length = psi.natDegree)
    (modulusDenotation : fromCoefficients modulusLow = psi.eraseLead) :
    fromCoefficients (canonicalArrayResult modulusLow values) =
      fromCoefficients values %ₘ psi := by
  rw [canonicalArrayResult, fromCoefficients_trimHighZeros]
  exact arrayResult_correct psi modulusLow values monic lowLength modulusDenotation

theorem reducePair_evaluate (psi : R[X]) (x y : R)
    (root : psi.eval x = 0) (value : Pair R[X]) :
    evaluateAt x y (reducePair psi value) = evaluateAt x y value := by
  simp [evaluateAt, reducePair, reduce_evaluate psi _ x root]

/-- Specialize each polynomial coefficient at a torsion root while retaining
    the formal `y` basis. This produces an element of the genuine quadratic
    algebra before choosing either sign of `y`. -/
def coefficientEval (x : R) (value : Pair R[X]) : Pair R :=
  ⟨value.constant.eval x, value.timesY.eval x⟩

theorem coefficientEval_mul (f : R[X]) (x : R)
    (left right : Pair R[X]) :
    coefficientEval x (mul f left right) =
      mul (f.eval x) (coefficientEval x left) (coefficientEval x right) := by
  apply Pair.ext <;> simp [coefficientEval, mul]

theorem coefficientEval_reducePair (psi : R[X]) (x : R)
    (root : psi.eval x = 0) (value : Pair R[X]) :
    coefficientEval x (reducePair psi value) =
      coefficientEval x value := by
  apply Pair.ext <;>
    simp [coefficientEval, reducePair, reduce_evaluate psi _ x root]

theorem evaluateAt_via_quadratic (f : R[X]) (x y : R)
    (curveEquation : y * y = f.eval x) (value : Pair R[X]) :
    quadraticEvaluationHom (f.eval x) y curveEquation
      (toQuadratic (f.eval x) (coefficientEval x value)) =
        evaluateAt x y value := by
  rw [quadraticEvaluationHom_pair]
  rfl

noncomputable def quotientMul (psi f : R[X]) (left right : Pair R[X]) : Pair R[X] :=
  reducePair psi (mul f left right)

/-- Quotient multiplication becomes ordinary multiplication in the quadratic
    algebra at every root of the modulus, before a `y` sign is selected. -/
theorem quotientMul_toQuadratic (psi f : R[X]) (x : R)
    (root : psi.eval x = 0) (left right : Pair R[X]) :
    toQuadratic (f.eval x) (coefficientEval x (quotientMul psi f left right)) =
      toQuadratic (f.eval x) (coefficientEval x left) *
        toQuadratic (f.eval x) (coefficientEval x right) := by
  rw [quotientMul, coefficientEval_reducePair psi x root,
    coefficientEval_mul, toQuadratic_mul]

def quadraticAt (f : R[X]) (x : R) (value : Pair R[X]) :
    QuadraticAlgebra R (f.eval x) 0 :=
  toQuadratic (f.eval x) (coefficientEval x value)

theorem quadraticAt_one (f : R[X]) (x : R) :
    quadraticAt f x one = 1 := by
  apply QuadraticAlgebra.ext <;>
    simp [quadraticAt, coefficientEval, one, toQuadratic,
      QuadraticAlgebra.re_one, QuadraticAlgebra.im_one]

theorem quadraticAt_quotientMul (psi f : R[X]) (x : R)
    (root : psi.eval x = 0) (left right : Pair R[X]) :
    quadraticAt f x (quotientMul psi f left right) =
      quadraticAt f x left * quadraticAt f x right :=
  quotientMul_toQuadratic psi f x root left right

theorem quotientMul_evaluate (psi f : R[X]) (x y : R)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : Pair R[X]) :
    evaluateAt x y (quotientMul psi f left right) =
      evaluateAt x y left * evaluateAt x y right := by
  rw [quotientMul, reducePair_evaluate psi x y root]
  simp only [evaluateAt, mul]
  simp only [eval_add, eval_mul]
  rw [← curveEquation]
  ring

noncomputable def quotientPower (psi f : R[X]) (value : Pair R[X]) : Nat → Pair R[X]
  | 0 => one
  | n + 1 => quotientMul psi f (quotientPower psi f value n) value

theorem quotientPower_evaluate (psi f : R[X]) (x y : R)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (value : Pair R[X]) (exponent : Nat) :
    evaluateAt x y (quotientPower psi f value exponent) =
      (evaluateAt x y value) ^ exponent := by
  induction exponent with
  | zero => simp [quotientPower, evaluateAt, one]
  | succ n ih =>
      rw [quotientPower, quotientMul_evaluate psi f x y root curveEquation, ih,
        pow_succ]

/-- The hosts' square-and-multiply loop, with its accumulator and mutable
    base represented explicitly. The exponent strictly halves on every
    nonzero iteration. -/
noncomputable def quotientBinaryPowerLoop (psi f : R[X])
    (exponent : Nat) (acc base : Pair R[X]) : Pair R[X] :=
  if zero : exponent = 0 then acc
  else
    let nextAcc := if exponent % 2 = 1 then quotientMul psi f acc base else acc
    quotientBinaryPowerLoop psi f (exponent / 2) nextAcc
      (quotientMul psi f base base)
termination_by exponent
decreasing_by
  exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

noncomputable def quotientBinaryPower (psi f : R[X])
    (value : Pair R[X]) (exponent : Nat) : Pair R[X] :=
  quotientBinaryPowerLoop psi f exponent one value

/-- The complete binary quotient-power loop refines ordinary powering in
    the quadratic algebra at a torsion root. No choice of a square-root sign
    is needed, so this also covers unresolved quadratic components. -/
theorem quotientBinaryPowerLoop_toQuadratic (psi f : R[X]) (x : R)
    (root : psi.eval x = 0)
    (exponent : Nat) (acc base : Pair R[X]) :
    quadraticAt f x (quotientBinaryPowerLoop psi f exponent acc base) =
      quadraticAt f x acc * (quadraticAt f x base) ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h n ih =>
      by_cases zero : n = 0
      · subst n
        simp [quotientBinaryPowerLoop]
      · have smaller : n / 2 < n :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        rw [quotientBinaryPowerLoop, dite_eq_right zero]
        rw [ih (n / 2) smaller]
        rw [quadraticAt_quotientMul psi f x root]
        by_cases odd : n % 2 = 1
        · rw [ite_eq_left odd, quadraticAt_quotientMul psi f x root]
          have exponentSplit : n = 2 * (n / 2) + 1 := by omega
          calc
            quadraticAt f x acc * quadraticAt f x base *
                (quadraticAt f x base * quadraticAt f x base) ^ (n / 2) =
                quadraticAt f x acc *
                  quadraticAt f x base ^ (2 * (n / 2) + 1) := by
              rw [← pow_two, ← pow_mul, pow_add, pow_one]
              ring
            _ = quadraticAt f x acc * quadraticAt f x base ^ n := by
              rw [← exponentSplit]
        · rw [ite_eq_right odd]
          have exponentSplit : n = 2 * (n / 2) := by omega
          calc
            quadraticAt f x acc *
                (quadraticAt f x base * quadraticAt f x base) ^ (n / 2) =
                quadraticAt f x acc *
                  quadraticAt f x base ^ (2 * (n / 2)) := by
              rw [← pow_two, ← pow_mul]
            _ = quadraticAt f x acc * quadraticAt f x base ^ n := by
              rw [← exponentSplit]

theorem quotientBinaryPower_toQuadratic (psi f : R[X]) (x : R)
    (root : psi.eval x = 0) (value : Pair R[X]) (exponent : Nat) :
    quadraticAt f x (quotientBinaryPower psi f value exponent) =
      (quadraticAt f x value) ^ exponent := by
  rw [quotientBinaryPower,
    quotientBinaryPowerLoop_toQuadratic psi f x root]
  simp [quadraticAt_one]

theorem quadraticAt_x (f : R[X]) (x : R) :
    quadraticAt f x (constant X) =
      (⟨x, 0⟩ : QuadraticAlgebra R (f.eval x) 0) := by
  apply QuadraticAlgebra.ext <;>
    simp [quadraticAt, coefficientEval, constant, toQuadratic]

theorem quadraticAt_y (f : R[X]) (x : R) :
    quadraticAt f x ySymbol =
      (⟨0, 1⟩ : QuadraticAlgebra R (f.eval x) 0) := by
  apply QuadraticAlgebra.ext <;>
    simp [quadraticAt, coefficientEval, ySymbol, toQuadratic]

/-- Both coordinate powers produced by the hosts agree in the quadratic
    algebra itself, before specializing `y` to either square root. -/
theorem quotientBinaryPower_quadratic_coordinates
    (psi f : R[X]) (x : R) (exponent : Nat)
    (root : psi.eval x = 0) :
    quadraticAt f x
        (quotientBinaryPower psi f (constant X) exponent) =
        (⟨x, 0⟩ : QuadraticAlgebra R (f.eval x) 0) ^ exponent ∧
      quadraticAt f x
        (quotientBinaryPower psi f ySymbol exponent) =
        (⟨0, 1⟩ : QuadraticAlgebra R (f.eval x) 0) ^ exponent := by
  constructor
  · rw [quotientBinaryPower_toQuadratic psi f x root,
      quadraticAt_x]
  · rw [quotientBinaryPower_toQuadratic psi f x root,
      quadraticAt_y]

/-- Every square-and-multiply state evaluates to its accumulator times the
    current base to the remaining exponent at each torsion root. -/
theorem quotientBinaryPowerLoop_evaluate (psi f : R[X]) (x y : R)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (exponent : Nat) (acc base : Pair R[X]) :
    evaluateAt x y (quotientBinaryPowerLoop psi f exponent acc base) =
      evaluateAt x y acc * (evaluateAt x y base) ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h n ih =>
      by_cases zero : n = 0
      · subst n
        simp [quotientBinaryPowerLoop]
      · have smaller : n / 2 < n :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        rw [quotientBinaryPowerLoop, dite_eq_right zero]
        rw [ih (n / 2) smaller]
        rw [quotientMul_evaluate psi f x y root curveEquation]
        by_cases odd : n % 2 = 1
        · rw [ite_eq_left odd, quotientMul_evaluate psi f x y root curveEquation]
          have exponentSplit : n = 2 * (n / 2) + 1 := by omega
          calc
            evaluateAt x y acc * evaluateAt x y base *
                (evaluateAt x y base * evaluateAt x y base) ^ (n / 2) =
                evaluateAt x y acc *
                  evaluateAt x y base ^ (2 * (n / 2) + 1) := by
              rw [← pow_two, ← pow_mul, pow_add, pow_one]
              ring
            _ = evaluateAt x y acc * evaluateAt x y base ^ n := by
              rw [← exponentSplit]
        · rw [ite_eq_right odd]
          have even : n % 2 = 0 := by omega
          have exponentSplit : n = 2 * (n / 2) := by omega
          calc
            evaluateAt x y acc *
                (evaluateAt x y base * evaluateAt x y base) ^ (n / 2) =
                evaluateAt x y acc * evaluateAt x y base ^ (2 * (n / 2)) := by
              rw [← pow_two, ← pow_mul]
            _ = evaluateAt x y acc * evaluateAt x y base ^ n := by
              rw [← exponentSplit]

theorem quotientBinaryPower_evaluate (psi f : R[X]) (x y : R)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (value : Pair R[X]) (exponent : Nat) :
    evaluateAt x y (quotientBinaryPower psi f value exponent) =
      (evaluateAt x y value) ^ exponent := by
  rw [quotientBinaryPower,
    quotientBinaryPowerLoop_evaluate psi f x y root curveEquation]
  simp [evaluateAt, one]

noncomputable def cubic (a b : R) : R[X] := X ^ 3 + C a * X + C b

theorem cubic_monic (a b : R) : (cubic a b).Monic := by
  unfold cubic
  rw [add_assoc]
  apply monic_X_pow_add
  have linear : degree (C a * X + C b) ≤ (1 : WithBot ℕ) := by
    apply (degree_add_le _ _).trans
    apply max_le
    · calc
        degree (C a * X) ≤ degree (C a) + degree X := degree_mul_le _ _
        _ ≤ (0 : WithBot ℕ) + 1 :=
          add_le_add degree_C_le degree_X_le
        _ = 1 := by norm_num
    · exact degree_C_le.trans (by norm_num)
  exact lt_of_le_of_lt linear (by norm_num)

theorem cubic_evaluate (a b x : R) :
    (cubic a b).eval x = x ^ 3 + a * x + b := by
  simp [cubic]

theorem quotientPower_on_curve (psi : R[X]) (a b x y : R)
    (torsionRoot : psi.eval x = 0)
    (curveEquation : y * y = x ^ 3 + a * x + b)
    (value : Pair R[X]) (exponent : Nat) :
    evaluateAt x y (quotientPower psi (cubic a b) value exponent) =
      (evaluateAt x y value) ^ exponent := by
  apply quotientPower_evaluate psi (cubic a b) x y torsionRoot
  simpa [cubic_evaluate] using curveEquation

/-- Evaluating the hosts' binary quotient-power loop on a torsion root gives
    exactly the two coordinate powers used to construct Frobenius points. -/
theorem quotientBinaryPower_coordinates_on_curve
    (psi : R[X]) (a b x y : R) (exponent : Nat)
    (torsionRoot : psi.eval x = 0)
    (curveEquation : y * y = x ^ 3 + a * x + b) :
    evaluateAt x y
        (quotientBinaryPower psi (cubic a b) (constant X) exponent) =
        x ^ exponent ∧
      evaluateAt x y
        (quotientBinaryPower psi (cubic a b) ySymbol exponent) =
        y ^ exponent := by
  have cubicEquation : y * y = (cubic a b).eval x := by
    simpa [cubic_evaluate] using curveEquation
  constructor
  · rw [quotientBinaryPower_evaluate psi (cubic a b) x y
      torsionRoot cubicEquation]
    simp [evaluateAt, constant]
  · rw [quotientBinaryPower_evaluate psi (cubic a b) x y
      torsionRoot cubicEquation]
    simp [evaluateAt, ySymbol]

end PolynomialQuotient

section DivisionPolynomialParity

/-! Both hosts store a division-polynomial intermediate as a coefficient and a
    zero/one `y` parity. `tagMul` is their `product` helper, including the
    `y² = f` reduction when both inputs contain `y`. -/

structure Tagged (R : Type*) where
  coefficient : R
  usesY : Bool

def tagDenote (value : Tagged R) : Pair R :=
  if value.usesY then ⟨0, value.coefficient⟩ else ⟨value.coefficient, 0⟩

def tagMul (f : R) (left right : Tagged R) : Tagged R :=
  if left.usesY then
    if right.usesY then ⟨left.coefficient * right.coefficient * f, false⟩
    else ⟨left.coefficient * right.coefficient, true⟩
  else
    ⟨left.coefficient * right.coefficient, right.usesY⟩

theorem tagMul_refines (f : R) (left right : Tagged R) :
    tagDenote (tagMul f left right) = mul f (tagDenote left) (tagDenote right) := by
  cases left with | mk lc ly =>
    cases right with | mk rc ry =>
      cases ly <;> cases ry <;>
        apply Pair.ext <;> simp [tagDenote, tagMul, mul]; ring

def tagCube (f : R) (value : Tagged R) : Tagged R :=
  tagMul f (tagMul f value value) value

theorem tagCube_refines (f : R) (value : Tagged R) :
    tagDenote (tagCube f value) =
      mul f (mul f (tagDenote value) (tagDenote value)) (tagDenote value) := by
  simp [tagCube, tagMul_refines]

def tagDifference (left right : Tagged R) : Option (Tagged R) :=
  if left.usesY = right.usesY then
    some ⟨left.coefficient - right.coefficient, left.usesY⟩
  else none

theorem tagDifference_refines (left right answer : Tagged R)
    (accepted : tagDifference left right = some answer) :
    tagDenote answer = add (tagDenote left) (neg (tagDenote right)) := by
  cases left with | mk lc ly =>
    cases right with | mk rc ry =>
      cases ly <;> cases ry <;> simp [tagDifference] at accepted
      all_goals subst answer; apply Pair.ext <;>
        simp [tagDenote, add, neg, sub_eq_add_neg]

theorem tagOddRecurrence_evenMiddle (f low evenMiddle high upper : R) :
    tagDifference
      (tagMul f (Tagged.mk upper true) (tagCube f (Tagged.mk evenMiddle true)))
      (tagMul f (Tagged.mk low false) (tagCube f (Tagged.mk high false))) =
    some (Tagged.mk (upper * evenMiddle ^ 3 * f ^ 2 - low * high ^ 3)
      false) := by
  simp [tagDifference, tagMul, tagCube]
  ring

theorem tagOddRecurrence_oddMiddle (f low oddMiddle high upper : R) :
    tagDifference
      (tagMul f (Tagged.mk upper false) (tagCube f (Tagged.mk oddMiddle false)))
      (tagMul f (Tagged.mk low true) (tagCube f (Tagged.mk high true))) =
    some (Tagged.mk (upper * oddMiddle ^ 3 - low * high ^ 3 * f ^ 2)
      false) := by
  simp [tagDifference, tagMul, tagCube]
  ring

def tagEvenNumerator (f : R) (psi : ℤ → Tagged R) (m : ℤ) :
    Option (Tagged R) :=
  (tagDifference
    (tagMul f (psi (m + 2))
      (tagMul f (psi (m - 1)) (psi (m - 1))))
    (tagMul f (psi (m - 2))
      (tagMul f (psi (m + 1)) (psi (m + 1))))).map
    (tagMul f (psi m))

theorem tagEvenNumerator_evenMiddle (f middle upper lower left right : R) :
    (tagDifference
      (tagMul f (Tagged.mk upper true)
        (tagMul f (Tagged.mk left false) (Tagged.mk left false)))
      (tagMul f (Tagged.mk lower true)
        (tagMul f (Tagged.mk right false) (Tagged.mk right false)))).map
      (tagMul f (Tagged.mk middle true)) =
    some (Tagged.mk
      (f * middle * (upper * left ^ 2 - lower * right ^ 2)) false) := by
  simp [tagDifference, tagMul]
  ring

theorem tagEvenNumerator_oddMiddle (f middle upper lower left right : R) :
    (tagDifference
      (tagMul f (Tagged.mk upper false)
        (tagMul f (Tagged.mk left true) (Tagged.mk left true)))
      (tagMul f (Tagged.mk lower false)
        (tagMul f (Tagged.mk right true) (Tagged.mk right true)))).map
      (tagMul f (Tagged.mk middle false)) =
    some (Tagged.mk
      (f * middle * (upper * left ^ 2 - lower * right ^ 2)) false) := by
  simp [tagDifference, tagMul]
  ring

/-! If the even-recurrence numerator is `f*q` with no `y`, the host returns
    `(q/2)*y`. Multiplying that result by `2y` reconstructs the numerator. -/
def evenQuotient (q half : R) : Tagged R := ⟨q * half, true⟩

theorem evenQuotient_refines (f q half : R) (twoHalf : (2 : R) * half = 1) :
    mul f (mul f (constant (2 : R)) ySymbol)
      (tagDenote (evenQuotient q half)) =
      tagDenote (Tagged.mk (f * q) false) := by
  apply Pair.ext <;> simp [mul, constant, ySymbol, tagDenote, evenQuotient]
  · calc
      f * (2 : R) * (q * half) = ((2 : R) * half) * (f * q) := by ring
      _ = f * q := by simp [twoHalf]

end DivisionPolynomialParity

section DivisionPolynomialBases

open Polynomial

def shortCurve (a b : R) : WeierstrassCurve R :=
  ⟨0, 0, 0, a, b⟩

noncomputable def hostPsi3 (a b : R) : R[X] :=
  C (-a * a) + C (12 * b) * X + C (6 * a) * X ^ 2 + C 3 * X ^ 4

theorem hostPsi3_eval (a b x : R) :
    (hostPsi3 a b).eval x =
      3 * x ^ 4 + 6 * a * x ^ 2 + 12 * b * x - a ^ 2 := by
  simp [hostPsi3]
  ring

noncomputable def hostPsi4Core (a b : R) : R[X] :=
  X ^ 6 + C (5 * a) * X ^ 4 + C (20 * b) * X ^ 3 -
    C (5 * a * a) * X ^ 2 - C (4 * a * b) * X - C (8 * b * b + a ^ 3)

theorem hostPsi3_eq_classical (a b : R) :
    hostPsi3 a b = (shortCurve a b).Ψ₃ := by
  simp [hostPsi3, shortCurve, WeierstrassCurve.Ψ₃,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  simp only [map_ofNat]
  ring

theorem hostPsi4Core_eq_classical (a b : R) :
    2 * hostPsi4Core a b = (shortCurve a b).preΨ₄ := by
  simp [hostPsi4Core, shortCurve, WeierstrassCurve.preΨ₄,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  simp only [map_ofNat]
  ring

theorem shortCurve_psi2Squared (a b : R) :
    (shortCurve a b).Ψ₂Sq = 4 * cubic a b := by
  simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
    WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆, cubic]
  simp only [map_ofNat]
  ring

theorem shortCurve_prePsi_odd_host (a b : R) (m : ℤ) :
    (shortCurve a b).preΨ (2 * m + 1) =
      (shortCurve a b).preΨ (m + 2) *
        (shortCurve a b).preΨ m ^ 3 *
        (if Even m then (4 * cubic a b) ^ 2 else 1) -
      (shortCurve a b).preΨ (m - 1) *
        (shortCurve a b).preΨ (m + 1) ^ 3 *
        (if Even m then 1 else (4 * cubic a b) ^ 2) := by
  rw [WeierstrassCurve.preΨ_odd, shortCurve_psi2Squared]

theorem shortCurve_prePsi_even_host (a b : R) (m : ℤ) :
    (shortCurve a b).preΨ (2 * m) =
      (shortCurve a b).preΨ m *
        ((shortCurve a b).preΨ (m - 1) ^ 2 *
          (shortCurve a b).preΨ (m + 2) -
         (shortCurve a b).preΨ (m - 2) *
          (shortCurve a b).preΨ (m + 1) ^ 2) := by
  rw [WeierstrassCurve.preΨ_even]
  ring

noncomputable def classicalTagged (a b : R) (n : ℤ) : Tagged R[X] :=
  if Even n then ⟨2 * (shortCurve a b).preΨ n, true⟩
  else ⟨(shortCurve a b).preΨ n, false⟩

theorem classicalTagged_one (a b : R) :
    classicalTagged a b 1 = ⟨1, false⟩ := by
  simp [classicalTagged, WeierstrassCurve.preΨ_one]

theorem classicalTagged_two (a b : R) :
    classicalTagged a b 2 = ⟨2, true⟩ := by
  simp [classicalTagged, WeierstrassCurve.preΨ_two]

theorem classicalTagged_three (a b : R) :
    classicalTagged a b 3 = ⟨hostPsi3 a b, false⟩ := by
  simp only [classicalTagged, ite_eq_right (show ¬Even (3 : ℤ) by decide),
    WeierstrassCurve.preΨ_three]
  rw [← hostPsi3_eq_classical]

theorem classicalTagged_four (a b : R) :
    classicalTagged a b 4 = ⟨4 * hostPsi4Core a b, true⟩ := by
  simp only [classicalTagged, ite_eq_left (show Even (4 : ℤ) by decide),
    WeierstrassCurve.preΨ_four]
  simp only [Tagged.mk.injEq, and_true]
  rw [← hostPsi4Core_eq_classical]
  ring

theorem classicalTagged_odd_recurrence (a b : R) (m : ℤ) :
    tagDifference
      (tagMul (cubic a b) (classicalTagged a b (m + 2))
        (tagCube (cubic a b) (classicalTagged a b m)))
      (tagMul (cubic a b) (classicalTagged a b (m - 1))
        (tagCube (cubic a b) (classicalTagged a b (m + 1)))) =
      some (classicalTagged a b (2 * m + 1)) := by
  have oddResult : ¬Even (2 * m + 1) := by simp
  by_cases hm : Even m
  · have plusTwo : Even (m + 2) := by simpa [Int.even_add] using hm
    have minusOne : ¬Even (m - 1) := by simp [hm]
    have plusOne : ¬Even (m + 1) := by simp [hm]
    simp only [classicalTagged, ite_eq_left hm, ite_eq_left plusTwo,
      ite_eq_right minusOne, ite_eq_right plusOne, ite_eq_right oddResult]
    rw [tagOddRecurrence_evenMiddle]
    congr 1
    rw [shortCurve_prePsi_odd_host]
    simp [hm]
    ring
  · have plusTwo : ¬Even (m + 2) := by simpa [Int.even_add] using hm
    have oddM : Odd m := Int.not_even_iff_odd.mp hm
    have minusOne : Even (m - 1) := by simp [oddM]
    have plusOne : Even (m + 1) := by simp [oddM]
    simp only [classicalTagged, ite_eq_right hm, ite_eq_right plusTwo,
      ite_eq_left minusOne, ite_eq_left plusOne, ite_eq_right oddResult]
    rw [tagOddRecurrence_oddMiddle]
    congr 1
    rw [shortCurve_prePsi_odd_host]
    simp [hm]
    ring

theorem classicalTagged_even_numerator (a b : R) (m : ℤ) :
    tagEvenNumerator (cubic a b) (classicalTagged a b) m =
      some (Tagged.mk
        (4 * cubic a b * (shortCurve a b).preΨ (2 * m)) false) := by
  by_cases hm : Even m
  · have plusTwo : Even (m + 2) := by simpa [Int.even_add] using hm
    have minusTwo : Even (m - 2) := by simpa [Int.even_sub] using hm
    have minusOne : ¬Even (m - 1) := by simp [hm]
    have plusOne : ¬Even (m + 1) := by simp [hm]
    simp only [tagEvenNumerator, classicalTagged, ite_eq_left hm,
      ite_eq_left plusTwo, ite_eq_left minusTwo,
      ite_eq_right minusOne, ite_eq_right plusOne]
    rw [tagEvenNumerator_evenMiddle]
    simp only [Option.some.injEq, Tagged.mk.injEq, and_true]
    rw [shortCurve_prePsi_even_host]
    ring
  · have oddM : Odd m := Int.not_even_iff_odd.mp hm
    have plusTwo : ¬Even (m + 2) := by simpa [Int.even_add] using hm
    have minusTwo : ¬Even (m - 2) := by simpa [Int.even_sub] using hm
    have minusOne : Even (m - 1) := by simp [oddM]
    have plusOne : Even (m + 1) := by simp [oddM]
    simp only [tagEvenNumerator, classicalTagged, ite_eq_right hm,
      ite_eq_right plusTwo, ite_eq_right minusTwo,
      ite_eq_left minusOne, ite_eq_left plusOne]
    rw [tagEvenNumerator_oddMiddle]
    simp only [Option.some.injEq, Tagged.mk.injEq, and_true]
    rw [shortCurve_prePsi_even_host]
    ring

theorem classicalTagged_even_division (a b : R) (m : ℤ) :
    let numerator := 4 * cubic a b * (shortCurve a b).preΨ (2 * m)
    numerator %ₘ cubic a b = 0 ∧
      numerator /ₘ cubic a b = 4 * (shortCurve a b).preΨ (2 * m) := by
  dsimp
  constructor
  · apply (modByMonic_eq_zero_iff_dvd (cubic_monic a b)).2
    refine ⟨4 * (shortCurve a b).preΨ (2 * m), ?_⟩
    ring
  · calc
      (4 * cubic a b * (shortCurve a b).preΨ (2 * m)) /ₘ cubic a b =
          (cubic a b * (4 * (shortCurve a b).preΨ (2 * m))) /ₘ
            cubic a b := by ring
      _ = 4 * (shortCurve a b).preΨ (2 * m) :=
        mul_divByMonic_cancel_left _ (cubic_monic a b)

theorem classicalTagged_even_output (a b : R) (m : ℤ)
    (half : R[X]) (twoHalf : (2 : R[X]) * half = 1) :
    evenQuotient (4 * (shortCurve a b).preΨ (2 * m)) half =
      classicalTagged a b (2 * m) := by
  have evenIndex : Even (2 * m) := even_two_mul m
  simp only [evenQuotient, classicalTagged, ite_eq_left evenIndex]
  apply congrArg (fun coefficient : R[X] => Tagged.mk coefficient true)
  calc
    4 * (shortCurve a b).preΨ (2 * m) * half =
        ((2 : R[X]) * half) *
          (2 * (shortCurve a b).preΨ (2 * m)) := by ring
    _ = 2 * (shortCurve a b).preΨ (2 * m) := by simp [twoHalf]

noncomputable def hostOddStep (a b : R) (psi : ℤ → Tagged R[X]) (m : ℤ) :
    Tagged R[X] :=
  (tagDifference
    (tagMul (cubic a b) (psi (m + 2)) (tagCube (cubic a b) (psi m)))
    (tagMul (cubic a b) (psi (m - 1))
      (tagCube (cubic a b) (psi (m + 1))))).getD ⟨0, false⟩

noncomputable def hostEvenStep (a b : R) (half : R[X])
    (psi : ℤ → Tagged R[X]) (m : ℤ) : Tagged R[X] := by
  classical
  exact match tagEvenNumerator (cubic a b) psi m with
  | some ⟨numerator, false⟩ =>
      if numerator %ₘ cubic a b = 0 then
        evenQuotient (numerator /ₘ cubic a b) half
      else ⟨0, false⟩
  | _ => ⟨0, false⟩

theorem classicalTagged_odd_step (a b : R) (m : ℤ) :
    hostOddStep a b (classicalTagged a b) m =
      classicalTagged a b (2 * m + 1) := by
  simp [hostOddStep, classicalTagged_odd_recurrence]

theorem classicalTagged_even_step (a b : R) (m : ℤ)
    (half : R[X]) (twoHalf : (2 : R[X]) * half = 1) :
    hostEvenStep a b half (classicalTagged a b) m =
      classicalTagged a b (2 * m) := by
  have numerator := classicalTagged_even_numerator a b m
  have division := classicalTagged_even_division a b m
  simp only [hostEvenStep, numerator, division.1, ↓reduceIte]
  rw [division.2]
  exact classicalTagged_even_output a b m half twoHalf

theorem hostOddStep_congr (a b : R) (psi phi : ℤ → Tagged R[X]) (m : ℤ)
    (upper : psi (m + 2) = phi (m + 2))
    (middle : psi m = phi m)
    (lower : psi (m - 1) = phi (m - 1))
    (high : psi (m + 1) = phi (m + 1)) :
    hostOddStep a b psi m = hostOddStep a b phi m := by
  unfold hostOddStep
  rw [upper, middle, lower, high]

theorem hostEvenStep_congr (a b : R) (half : R[X])
    (psi phi : ℤ → Tagged R[X]) (m : ℤ)
    (upper : psi (m + 2) = phi (m + 2))
    (middle : psi m = phi m)
    (left : psi (m - 1) = phi (m - 1))
    (lower : psi (m - 2) = phi (m - 2))
    (right : psi (m + 1) = phi (m + 1)) :
    hostEvenStep a b half psi m = hostEvenStep a b half phi m := by
  simp only [hostEvenStep, tagEvenNumerator]
  rw [upper, middle, left, lower, right]

theorem hostRecurrence_unique (a b : R) (half : R[X])
    (twoHalf : (2 : R[X]) * half = 1) (psi : ℤ → Tagged R[X])
    (baseOne : psi 1 = ⟨1, false⟩)
    (baseTwo : psi 2 = ⟨2, true⟩)
    (baseThree : psi 3 = ⟨hostPsi3 a b, false⟩)
    (baseFour : psi 4 = ⟨4 * hostPsi4Core a b, true⟩)
    (oddRule : ∀ m : ℕ, 2 ≤ m →
      psi (2 * (m : ℤ) + 1) = hostOddStep a b psi m)
    (evenRule : ∀ m : ℕ, 3 ≤ m →
      psi (2 * (m : ℤ)) = hostEvenStep a b half psi m) :
    ∀ n : ℕ, 1 ≤ n →
      psi (n : ℤ) = classicalTagged a b (n : ℤ) := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n ih =>
      intro positive
      by_cases one : n = 1
      · subst n; simpa [classicalTagged_one] using baseOne
      by_cases two : n = 2
      · subst n; simpa [classicalTagged_two] using baseTwo
      by_cases three : n = 3
      · subst n; simpa [classicalTagged_three] using baseThree
      by_cases four : n = 4
      · subst n; simpa [classicalTagged_four] using baseFour
      have large : 5 ≤ n := by omega
      by_cases odd : n % 2 = 1
      · let m := n / 2
        have ready : 2 ≤ m := by dsimp [m]; omega
        have nEq : n = 2 * m + 1 := by dsimp [m]; omega
        have upper : psi ((m : ℤ) + 2) =
            classicalTagged a b ((m : ℤ) + 2) := by
          simpa only [Nat.cast_add, Nat.cast_ofNat] using
            ih (m + 2) (by omega) (by omega)
        have middle : psi (m : ℤ) = classicalTagged a b (m : ℤ) :=
          ih m (by omega) (by omega)
        have lower : psi ((m : ℤ) - 1) =
            classicalTagged a b ((m : ℤ) - 1) := by
          simpa only [Nat.cast_sub (by omega : 1 ≤ m), Nat.cast_one] using
            ih (m - 1) (by omega) (by omega)
        have high : psi ((m : ℤ) + 1) =
            classicalTagged a b ((m : ℤ) + 1) := by
          simpa only [Nat.cast_add, Nat.cast_one] using
            ih (m + 1) (by omega) (by omega)
        have result : psi (2 * (m : ℤ) + 1) =
            classicalTagged a b (2 * (m : ℤ) + 1) := by
          rw [oddRule m ready,
            hostOddStep_congr a b psi (classicalTagged a b) (m : ℤ)
              upper middle lower high,
            classicalTagged_odd_step]
        simpa [nEq] using result
      · let m := n / 2
        have ready : 3 ≤ m := by dsimp [m]; omega
        have nEq : n = 2 * m := by dsimp [m]; omega
        have upper : psi ((m : ℤ) + 2) =
            classicalTagged a b ((m : ℤ) + 2) := by
          simpa only [Nat.cast_add, Nat.cast_ofNat] using
            ih (m + 2) (by omega) (by omega)
        have middle : psi (m : ℤ) = classicalTagged a b (m : ℤ) :=
          ih m (by omega) (by omega)
        have left : psi ((m : ℤ) - 1) =
            classicalTagged a b ((m : ℤ) - 1) := by
          simpa only [Nat.cast_sub (by omega : 1 ≤ m), Nat.cast_one] using
            ih (m - 1) (by omega) (by omega)
        have lower : psi ((m : ℤ) - 2) =
            classicalTagged a b ((m : ℤ) - 2) := by
          simpa only [Nat.cast_sub (by omega : 2 ≤ m), Nat.cast_ofNat] using
            ih (m - 2) (by omega) (by omega)
        have right : psi ((m : ℤ) + 1) =
            classicalTagged a b ((m : ℤ) + 1) := by
          simpa only [Nat.cast_add, Nat.cast_one] using
            ih (m + 1) (by omega) (by omega)
        have result : psi (2 * (m : ℤ)) =
            classicalTagged a b (2 * (m : ℤ)) := by
          rw [evenRule m ready,
            hostEvenStep_congr a b half psi (classicalTagged a b) (m : ℤ)
              upper middle left lower right,
            classicalTagged_even_step a b (m : ℤ) half twoHalf]
        simpa [nEq] using result

theorem oddRecurrence_indices (m : ℕ) (ready : 2 ≤ m) :
    1 ≤ m - 1 ∧ m + 2 < 2 * m + 1 ∧
      m < 2 * m + 1 ∧ m + 1 < 2 * m + 1 := by
  omega

theorem evenRecurrence_indices (m : ℕ) (ready : 3 ≤ m) :
    1 ≤ m - 2 ∧ m + 2 < 2 * m ∧
      m - 1 < 2 * m ∧ m + 1 < 2 * m := by
  omega

end DivisionPolynomialBases

theorem concrete_psi3_root :
    (hostPsi3 (2 : ZMod 1009) 3).eval 841 = 0 := by
  norm_num [hostPsi3]
  decide

theorem concrete_psi3_point_on_curve :
    (163 : ZMod 1009) * 163 = 841 ^ 3 + 2 * 841 + 3 := by
  decide

end Cryptopals.SchoofTorsionRing
