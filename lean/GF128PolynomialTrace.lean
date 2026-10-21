import GF128Trace

/-! The modular polynomial trace used by the GCM root splitter. -/
namespace Cryptopals.GF128PolynomialTrace

open Polynomial

set_option maxRecDepth 10000

abbrev Field := GF128Rabin.GCMField

noncomputable def traceFuel (modulus : Polynomial Field) :
    Nat → Polynomial Field → Polynomial Field → Polynomial Field
  | 0, _, result => result
  | steps + 1, term, result =>
      traceFuel modulus steps ((term * term) %ₘ modulus) (result + term)

theorem eval_modByMonic_at_root (modulus value : Polynomial Field) (root : Field)
    (rootOf : modulus.eval root = 0) :
    (value %ₘ modulus).eval root = value.eval root := by
  simpa only [eval₂_id] using
    (Polynomial.eval₂_modByMonic_eq_self_of_root
      (f := RingHom.id Field) (p := value) (q := modulus) (x := root)
      (by simpa only [eval₂_id] using rootOf))

theorem traceFuel_eval (modulus term result : Polynomial Field) (root : Field)
    (rootOf : modulus.eval root = 0) (steps : Nat) :
    (traceFuel modulus steps term result).eval root =
      result.eval root + ∑ index ∈ Finset.range steps, (term.eval root) ^ (2 ^ index) := by
  induction steps generalizing term result with
  | zero => simp [traceFuel]
  | succ steps inductionHypothesis =>
      rw [traceFuel, inductionHypothesis, eval_add,
        eval_modByMonic_at_root modulus _ root rootOf, eval_mul,
        Finset.sum_range_succ']
      simp only [GF128Trace.square_power, pow_zero, pow_one]
      abel

noncomputable def tracePolynomial (modulus seed : Polynomial Field) :
    Polynomial Field := traceFuel modulus 128 (seed %ₘ modulus) 0

theorem tracePolynomial_eval (modulus seed : Polynomial Field) (root : Field)
    (rootOf : modulus.eval root = 0) :
    (tracePolynomial modulus seed).eval root =
      algebraMap (ZMod 2) Field
        (Algebra.trace (ZMod 2) Field (seed.eval root)) := by
  let _ : Finite Field := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  rw [tracePolynomial, traceFuel_eval modulus _ _ root rootOf,
    eval_zero, zero_add, eval_modByMonic_at_root modulus seed root rootOf]
  have formula := FiniteField.algebraMap_trace_eq_sum_pow (ZMod 2) Field
    (seed.eval root)
  simpa only [GF128Trace.field_dimension, show Nat.card (ZMod 2) = 2 by simp]
    using formula.symm

theorem trace_separates_distinct (left right : Field) (different : left ≠ right) :
    ∃ index : Fin GF128Polynomial.modulus.natDegree,
      Algebra.trace (ZMod 2) Field
          (left * (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index) ≠
        Algebra.trace (ZMod 2) Field
          (right * (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index) := by
  obtain ⟨index, separates⟩ :=
    GF128Rabin.trace_power_basis_separates (left - right) (sub_ne_zero.mpr different)
  refine ⟨index, ?_⟩
  intro equal
  apply separates
  rw [sub_mul, map_sub, sub_eq_zero]
  exact equal

noncomputable def basisSeed (index : Fin 128) : Polynomial Field :=
  C (GF128Rabin.wordToField (GF128Trace.wordBasis index)) * X

theorem basisSeed_eval (index : Fin 128) (root : Field) :
    (basisSeed index).eval root =
      GF128Rabin.wordToField (GF128Trace.wordBasis index) * root := by
  simp only [basisSeed, eval_mul, eval_C, eval_X]

theorem polynomial_trace_basis_separates (modulus : Polynomial Field)
    (left right : Field) (leftRoot : modulus.eval left = 0)
    (rightRoot : modulus.eval right = 0) (different : left ≠ right) :
    ∃ index : Fin 128,
      (tracePolynomial modulus (basisSeed index)).eval left ≠
        (tracePolynomial modulus (basisSeed index)).eval right := by
  obtain ⟨index, separates⟩ := trace_separates_distinct left right different
  let bit : Fin 128 :=
    ⟨index.val, by simpa only [GF128Polynomial.modulus_natDegree] using index.isLt⟩
  have mapped : GF128Rabin.wordToField (GF128Trace.wordBasis bit) =
      (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index := by
    rw [GF128Trace.wordBasis_maps_to_powerBasis]
    congr 1
  refine ⟨bit, ?_⟩
  intro equal
  rw [tracePolynomial_eval modulus (basisSeed bit) left leftRoot,
    tracePolynomial_eval modulus (basisSeed bit) right rightRoot,
    basisSeed_eval, basisSeed_eval, mapped] at equal
  apply separates
  apply (algebraMap (ZMod 2) Field).injective
  simpa only [mul_comm
      ((AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index) left,
    mul_comm ((AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index) right]
    using equal

private theorem zmod2_binary (z : ZMod 2) : z = 0 ∨ z = 1 := by
  fin_cases z
  · left; rfl
  · right; rfl


private theorem trace_binary (f seed : Polynomial Field) (r : Field) (hr : f.eval r = 0) :
    (Cryptopals.GF128PolynomialTrace.tracePolynomial f seed).eval r = 0 ∨
      (Cryptopals.GF128PolynomialTrace.tracePolynomial f seed).eval r = 1 := by
  rw [Cryptopals.GF128PolynomialTrace.tracePolynomial_eval f seed r hr]
  have bits := zmod2_binary (Algebra.trace (ZMod 2) Field (seed.eval r))
  rcases bits with zero | one
  · left; simp only [zero, map_zero]
  · right; simp only [one, map_one]

private theorem gcd_root_iff (f g : Polynomial Field) (r : Field) :
    (EuclideanDomain.gcd f g).eval r = 0 ↔ f.eval r = 0 ∧ g.eval r = 0 := by
  classical
  exact Polynomial.isRoot_gcd_iff_isRoot_left_right

theorem polynomial_trace_gcd_splits_roots (f : Polynomial Field) (left right : Field)
    (leftRoot : f.eval left = 0) (rightRoot : f.eval right = 0)
    (different : left ≠ right) :
    ∃ index : Fin 128,
      let split := EuclideanDomain.gcd f (tracePolynomial f (basisSeed index))
      (split.eval left = 0 ∧ split.eval right ≠ 0) ∨
        (split.eval right = 0 ∧ split.eval left ≠ 0) := by
  classical
  obtain ⟨index, differs⟩ :=
    polynomial_trace_basis_separates f left right leftRoot rightRoot different
  let trace := tracePolynomial f (basisSeed index)
  let split := EuclideanDomain.gcd f trace
  refine ⟨index, ?_⟩
  change (split.eval left = 0 ∧ split.eval right ≠ 0) ∨
    (split.eval right = 0 ∧ split.eval left ≠ 0)
  have leftBit := trace_binary f (basisSeed index) left leftRoot
  have rightBit := trace_binary f (basisSeed index) right rightRoot
  rcases leftBit with leftZero | leftOne
  · left
    have rightNonzero : trace.eval right ≠ 0 := by
      intro rightZero
      exact differs (leftZero.trans rightZero.symm)
    constructor
    · exact (gcd_root_iff f trace left).2 ⟨leftRoot, leftZero⟩
    · intro rightZero
      exact rightNonzero ((gcd_root_iff f trace right).1 rightZero).2
  · right
    have rightZero : trace.eval right = 0 := by
      rcases rightBit with zero | one
      · exact zero
      · exact False.elim (differs (leftOne.trans one.symm))
    constructor
    · exact (gcd_root_iff f trace right).2 ⟨rightRoot, rightZero⟩
    · intro leftZero
      have traceLeftZero := ((gcd_root_iff f trace left).1 leftZero).2
      exact one_ne_zero (leftOne.symm.trans traceLeftZero)

theorem proper_degree_of_separated_roots (f trace : Polynomial Field)
    (left right : Field) (nonzero : f ≠ 0)
    (retains : (EuclideanDomain.gcd f trace).eval left = 0)
    (omits : (EuclideanDomain.gcd f trace).eval right ≠ 0)
    (rightRoot : f.eval right = 0) :
    0 < (EuclideanDomain.gcd f trace).natDegree ∧
      (EuclideanDomain.gcd f trace).natDegree < f.natDegree := by
  classical
  let split := EuclideanDomain.gcd f trace
  have divides : split ∣ f := EuclideanDomain.gcd_dvd_left f trace
  have splitNonzero : split ≠ 0 := ne_zero_of_dvd_ne_zero nonzero divides
  have rootFactor : X - C left ∣ split := by
    apply Polynomial.dvd_iff_isRoot.mpr
    exact retains
  have lower := Polynomial.natDegree_le_of_dvd rootFactor splitNonzero
  have positive : 0 < split.natDegree := by
    rw [natDegree_X_sub_C] at lower
    omega
  have strict : split.natDegree < f.natDegree := by
    by_contra notLess
    have reversed : f.natDegree ≤ split.natDegree := Nat.le_of_not_gt notLess
    have associated := Polynomial.associated_of_dvd_of_natDegree_le
      divides nonzero reversed
    obtain ⟨quotient, equation⟩ := associated.dvd'
    have root : split.eval right = 0 := by
      rw [equation, eval_mul, rightRoot, zero_mul]
    exact omits root
  exact ⟨positive, strict⟩


theorem polynomial_trace_has_proper_gcd (f : Polynomial Field)
    (left right : Field) (nonzero : f ≠ 0)
    (leftRoot : f.eval left = 0) (rightRoot : f.eval right = 0)
    (different : left ≠ right) :
    ∃ index : Fin 128,
      let split := EuclideanDomain.gcd f (tracePolynomial f (basisSeed index))
      0 < split.natDegree ∧ split.natDegree < f.natDegree := by
  obtain ⟨index, splitRoots⟩ :=
    polynomial_trace_gcd_splits_roots f left right leftRoot rightRoot different
  refine ⟨index, ?_⟩
  change 0 < (EuclideanDomain.gcd f (tracePolynomial f (basisSeed index))).natDegree ∧
    (EuclideanDomain.gcd f (tracePolynomial f (basisSeed index))).natDegree < f.natDegree
  rcases splitRoots with ⟨retains, omits⟩ | ⟨retains, omits⟩
  · exact proper_degree_of_separated_roots f _ left right nonzero retains omits rightRoot
  · exact proper_degree_of_separated_roots f _ right left nonzero retains omits leftRoot

def basisOrder : List (Fin 128) := (List.finRange 128).reverse

theorem basisOrder_contains (index : Fin 128) : index ∈ basisOrder := by
  simp [basisOrder]

def properSplit (f : Polynomial Field) (index : Fin 128) : Prop :=
  let split := EuclideanDomain.gcd f (tracePolynomial f (basisSeed index))
  0 < split.natDegree ∧ split.natDegree < f.natDegree

noncomputable def firstProperSeed (f : Polynomial Field) : Option (Fin 128) := by
  classical
  exact basisOrder.find? (fun index => decide (properSplit f index))

theorem firstProperSeed_succeeds (f : Polynomial Field)
    (left right : Field) (nonzero : f ≠ 0)
    (leftRoot : f.eval left = 0) (rightRoot : f.eval right = 0)
    (different : left ≠ right) :
    ∃ index : Fin 128, firstProperSeed f = some index ∧ properSplit f index := by
  classical
  obtain ⟨witness, valid⟩ :=
    polynomial_trace_has_proper_gcd f left right nonzero leftRoot rightRoot different
  have validProper : properSplit f witness := valid
  have existsValid : (basisOrder.find? (fun index => decide (properSplit f index))).isSome := by
    apply List.find?_isSome.mpr
    exact ⟨witness, basisOrder_contains witness, by simpa only [decide_eq_true_eq] using validProper⟩
  unfold firstProperSeed
  cases result : basisOrder.find? (fun index => decide (properSplit f index)) with
  | none => simp [result] at existsValid
  | some index =>
      refine ⟨index, rfl, ?_⟩
      simpa only [decide_eq_true_eq] using (List.find?_some result)

theorem firstProperSeed_sound (f : Polynomial Field) (index : Fin 128)
    (found : firstProperSeed f = some index) : properSplit f index := by
  classical
  unfold firstProperSeed at found
  simpa only [decide_eq_true_eq] using (List.find?_some found)

end Cryptopals.GF128PolynomialTrace
