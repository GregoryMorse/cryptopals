import SchoofTorsionFibers
import SchoofIntBridge
import MathlibCurveOrder
import Mathlib.GroupTheory.Perm.Cycle.Type
import Mathlib.FieldTheory.Finite.GaloisField

/-! The group-theoretic and geometric meaning of the Schoof host's
    auxiliary prime two: rational roots of the curve cubic are precisely
    the nonidentity rational two-torsion points. -/
namespace Cryptopals.SchoofTwoTorsion

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing (fromCoefficients)
open Polynomial

/-- A finite additive group has even cardinality exactly when it has a
    nonzero point annihilated by two. -/
theorem two_dvd_card_iff_exists_two_torsion
    {G : Type*} [AddCommGroup G] [Finite G] :
    2 ∣ Nat.card G ↔ ∃ point : G, point ≠ 0 ∧ 2 • point = 0 := by
  classical
  constructor
  · intro even
    obtain ⟨point, order⟩ :=
      exists_prime_addOrderOf_dvd_card' 2 even
    refine ⟨point, ?_, ?_⟩
    · intro zero
      simp [zero] at order
    · rw [← order]
      exact addOrderOf_nsmul_eq_zero point
  · rintro ⟨point, nonzero, killed⟩
    have order := Cryptopals.SchoofTraceCRT.prime_torsion_exact_order
      2 (by decide) point nonzero killed
    rw [← order]
    exact addOrderOf_dvd_natCard point

/-- In characteristic other than two, a finite short-curve point is killed
    by two if and only if its ordinate is zero. -/
theorem two_torsion_iff_y_zero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (onCurve : (shortCurve a b).Nonsingular x y) :
    2 • (WeierstrassCurve.Affine.Point.some x y onCurve) = 0 ↔ y = 0 := by
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  constructor
  · intro killed
    have twice : point + point = 0 := by
      simpa only [two_nsmul] using killed
    have selfNeg : point = -point := by
      calc
        point = point + (point + -point) := by simp
        _ = (point + point) + -point := by ac_rfl
        _ = -point := by rw [twice]; simp
    have coordinates := congrArg (groupAffine a b) selfNeg
    have signs : y = -y := by
      rw [WeierstrassCurve.Affine.Point.neg_some] at coordinates
      simpa [point, groupAffine,
        WeierstrassCurve.Affine.negY, shortCurve] using coordinates
    have product : (2 : K) * y = 0 := by linear_combination signs
    exact (mul_eq_zero.mp product).resolve_left twoNonzero
  · intro zeroY
    have selfNeg : point = -point := by
      apply groupAffine_injective a b
      rw [WeierstrassCurve.Affine.Point.neg_some]
      simp [point, groupAffine,
        WeierstrassCurve.Affine.negY, shortCurve, zeroY]
    have twice : point + point = 0 := by
      calc
        point + point = point + -point := by rw [← selfNeg]
        _ = 0 := add_neg_cancel point
    simpa only [two_nsmul] using twice

/-- A root of `x³+ax+b` is exactly a nonidentity rational point of order
    dividing two, with the point's ordinate forced to zero. -/
theorem cubic_root_iff_exists_two_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) :
    (∃ x : K, (Cryptopals.SchoofTorsionRing.cubic a b).eval x = 0) ↔
      (∃ point : (shortCurve a b).Point,
        point ≠ 0 ∧ 2 • point = 0) := by
  constructor
  · rintro ⟨x, root⟩
    have equation : (shortCurve a b).Equation x 0 := by
      rw [(shortCurve a b).equation_iff]
      simpa [shortCurve, Cryptopals.SchoofTorsionRing.cubic]
        using root.symm
    have onCurve := (shortCurve a b).equation_iff_nonsingular.mp equation
    refine ⟨WeierstrassCurve.Affine.Point.some x 0 onCurve, by simp, ?_⟩
    exact (two_torsion_iff_y_zero a b x 0 twoNonzero onCurve).2 rfl
  · rintro ⟨point, nonzero, killed⟩
    cases point with
    | zero => exact False.elim (nonzero rfl)
    | some x y onCurve =>
        have zeroY := (two_torsion_iff_y_zero a b x y
          twoNonzero onCurve).1 killed
        refine ⟨x, ?_⟩
        have equation := onCurve.1
        rw [(shortCurve a b).equation_iff] at equation
        simpa [shortCurve, Cryptopals.SchoofTorsionRing.cubic, zeroY]
          using equation.symm

/-- The curve order is even exactly when the curve cubic has a root in
    the coefficient field. This is the mathematical predicate behind the
    first Schoof auxiliary-prime branch. -/
theorem two_dvd_curve_card_iff_cubic_root
    {K : Type*} [Field K] [Finite K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) :
    2 ∣ Nat.card (shortCurve a b).Point ↔
      ∃ x : K, (Cryptopals.SchoofTorsionRing.cubic a b).eval x = 0 := by
  exact (two_dvd_card_iff_exists_two_torsion
    (G := (shortCurve a b).Point)).trans
      (cubic_root_iff_exists_two_torsion a b twoNonzero).symm

/-- For an odd prime field, the Schoof trace is even exactly when the
    cubic has a rational root. The host's `ell=2` residue is therefore
    the parity of the trace, once its polynomial gcd test is refined to
    rational-root existence. -/
theorem trace_mod_two_iff_cubic_root
    (p : ℕ) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic] :
    ((p : ℤ) + 1 - (Nat.card (shortCurve a b).Point : ℤ)) % 2 = 0 ↔
      ∃ x : ZMod p,
        (Cryptopals.SchoofTorsionRing.cubic a b).eval x = 0 := by
  have twoNonzero : (2 : ZMod p) ≠ 0 := by
    intro zero
    have divides : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp zero
    exact (by omega : ¬ p ≤ 2) (Nat.le_of_dvd (by decide : 0 < 2) divides)
  have parity : Odd p := by
    exact (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
  rw [← two_dvd_curve_card_iff_cubic_root a b twoNonzero]
  obtain ⟨k, hk⟩ := parity
  have pForm : p = 2 * k + 1 := by omega
  have pMod : (p : ℤ) % 2 = 1 := by omega
  constructor
  · intro evenTrace
    have evenCard : (Nat.card (shortCurve a b).Point : ℤ) % 2 = 0 := by
      omega
    exact (Int.natCast_dvd_natCast).mp (Int.dvd_of_emod_eq_zero evenCard)
  · intro evenCard
    have evenCardInt : (Nat.card (shortCurve a b).Point : ℤ) % 2 = 0 := by
      exact Int.emod_eq_zero_of_dvd
        ((Int.natCast_dvd_natCast).mpr evenCard)
    omega

/-- Over a finite field, the gcd with `X^q-X` has positive degree exactly
    when the tested polynomial has a rational root. This is the algebraic
    justification for Schoof's host-level cubic gcd test. -/
theorem positive_gcd_degree_iff_rational_root
    {K : Type*} [Field K] [Fintype K] [DecidableEq K]
    (f : Polynomial K) :
    0 < (EuclideanDomain.gcd f
      (X ^ Nat.card K - X : Polynomial K)).natDegree ↔
      ∃ x : K, f.eval x = 0 := by
  classical
  let xp : Polynomial K := X ^ Nat.card K - X
  let common := EuclideanDomain.gcd f xp
  have xpNonzero : xp ≠ 0 :=
    FiniteField.X_pow_card_sub_X_ne_zero K Finite.one_lt_card
  have commonNonzero : common ≠ 0 := by
    intro zero
    exact xpNonzero (EuclideanDomain.gcd_eq_zero_iff.mp zero).2
  constructor
  · intro positive
    have split : common.Splits :=
      Polynomial.Splits.of_dvd
        (Polynomial.splits_X_pow_nat_card_sub_X (K := K))
        xpNonzero (EuclideanDomain.gcd_dvd_right f xp)
    have rootsPositive : 0 < common.roots.card := by
      change 0 < common.natDegree at positive
      rwa [split.natDegree_eq_card_roots] at positive
    obtain ⟨x, member⟩ := Multiset.card_pos_iff_exists_mem.mp rootsPositive
    have root : common.eval x = 0 :=
      (Polynomial.mem_roots commonNonzero).mp member
    exact ⟨x, Polynomial.root_left_of_root_gcd root⟩
  · rintro ⟨x, root⟩
    have xpRoot : xp.eval x = 0 := by
      simp [xp, Nat.card_eq_fintype_card, FiniteField.pow_card]
    have commonRoot : common.eval x = 0 :=
      Polynomial.eval_gcd_eq_zero root xpRoot
    have positive : 0 < common.natDegree :=
      Polynomial.natDegree_pos_of_eval₂_root commonNonzero
        (RingHom.id K)
        (by simpa [xp, common, Nat.card_eq_fintype_card] using commonRoot)
        (by intro z hz; simpa using hz)
    exact positive

/-- Replacing `X^p` by the host's remainder modulo the cubic leaves the
    gcd test unchanged. This is the exact algebraic reduction in both
    Python and C# before their `ell=2` branch checks the gcd length. -/
theorem gcd_sub_X_of_same_power_remainder
    {K : Type*} [Field K] [DecidableEq K]
    (f remainder : Polynomial K) (p : ℕ)
    (sameRemainder : remainder % f = (X ^ p : Polynomial K) % f) :
    EuclideanDomain.gcd f (remainder - X) =
      EuclideanDomain.gcd f (X ^ p - X : Polynomial K) := by
  calc
    EuclideanDomain.gcd f (remainder - X) =
        EuclideanDomain.gcd ((remainder - X) % f) f :=
      EuclideanDomain.gcd_val f (remainder - X)
    _ = EuclideanDomain.gcd ((X ^ p - X : Polynomial K) % f) f := by
      rw [sub_mod, sameRemainder, ← sub_mod]
    _ = EuclideanDomain.gcd f (X ^ p - X : Polynomial K) :=
      (EuclideanDomain.gcd_val f (X ^ p - X : Polynomial K)).symm

/-- The modeled `ell=2` gcd predicate returns zero precisely when the
    actual integer trace is even; otherwise its residue is one. -/
theorem trace_mod_two_iff_positive_cubic_gcd_degree
    (p : ℕ) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic] :
    ((p : ℤ) + 1 - (Nat.card (shortCurve a b).Point : ℤ)) % 2 = 0 ↔
      0 < (EuclideanDomain.gcd
        (Cryptopals.SchoofTorsionRing.cubic a b)
        (X ^ p - X : Polynomial (ZMod p))).natDegree := by
  rw [trace_mod_two_iff_cubic_root p large a b]
  have card : Nat.card (ZMod p) = p := by
    rw [Nat.card_eq_fintype_card, ZMod.card]
  simpa only [card] using
    (positive_gcd_degree_iff_rational_root
      (Cryptopals.SchoofTorsionRing.cubic a b)).symm

/-- The exact gcd test after the host's modular-power step returns the
    correct trace parity, provided the power routine supplies its proved
    remainder postcondition. -/
theorem trace_mod_two_iff_remainder_gcd_degree
    (p : ℕ) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (remainder : Polynomial (ZMod p))
    (sameRemainder : remainder %
        (Cryptopals.SchoofTorsionRing.cubic a b) =
      (X ^ p : Polynomial (ZMod p)) %
        (Cryptopals.SchoofTorsionRing.cubic a b)) :
    ((p : ℤ) + 1 - (Nat.card (shortCurve a b).Point : ℤ)) % 2 = 0 ↔
      0 < (EuclideanDomain.gcd
        (Cryptopals.SchoofTorsionRing.cubic a b)
        (remainder - X)).natDegree := by
  rw [gcd_sub_X_of_same_power_remainder
    (Cryptopals.SchoofTorsionRing.cubic a b) remainder p sameRemainder]
  exact trace_mod_two_iff_positive_cubic_gcd_degree p large a b

/-- The literal canonical integer-array gcd is longer than one cell
    exactly when the mathematical polynomial gcd has positive degree.
    The nonzero right input is the host's monic curve cubic. -/
theorem source_gcd_length_iff_positive_degree
    (p : ℕ) [Fact (Nat.Prime p)] (left right : List ℤ)
    (rightNonzero : fromCoefficients (castCoefficients p right) ≠ 0) :
    1 < (sourceMonicGcd p left right).length ↔
      0 < (EuclideanDomain.gcd
        (fromCoefficients (castCoefficients p right))
        (fromCoefficients (castCoefficients p left))).natDegree := by
  let outputArray := sourceMonicGcd p left right
  let output := fromCoefficients (castCoefficients p outputArray)
  let g := EuclideanDomain.gcd
    (fromCoefficients (castCoefficients p right))
    (fromCoefficients (castCoefficients p left))
  have gNonzero : g ≠ 0 := by
    intro zero
    exact rightNonzero (EuclideanDomain.gcd_eq_zero_iff.mp zero).1
  have spec := sourceMonicGcd_spec p left right
  change (output = 0 ∧ g = 0) ∨
    (output.Monic ∧ ∃ scalar : ZMod p,
      scalar ≠ 0 ∧ output = g * C scalar) at spec
  obtain ⟨monic, scalar, scalarNonzero, outputEq⟩ :=
    spec.resolve_left (by intro zero; exact gNonzero zero.2)
  have outputNonzero : output ≠ 0 := monic.ne_zero
  have arrayNonempty : outputArray ≠ [] := by
    intro empty
    apply outputNonzero
    simp [output, outputArray, empty, castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  have canonical := sourceMonicGcd_canonical p left right
  have outputDegree := normalizeFieldArray_natDegree p outputArray (by
    simpa only [outputArray, canonical] using arrayNonempty)
  rw [show normalizeFieldArray p outputArray = outputArray from canonical] at outputDegree
  have equalDegree : output.natDegree = g.natDegree := by
    rw [outputEq, Polynomial.natDegree_mul gNonzero
      (Polynomial.C_ne_zero.mpr scalarNonzero)]
    simp
  change output.natDegree = outputArray.length - 1 at outputDegree
  change 1 < outputArray.length ↔ 0 < g.natDegree
  rw [← equalDegree, outputDegree]
  have positive : 0 < outputArray.length := List.length_pos_of_ne_nil arrayNonempty
  omega

/-- The literal integer-array predicate in the Python/C# `ell=2` branch
    equals the parity of the actual curve trace. The two representation
    premises identify the arrays produced by the host power/subtraction
    code with their polynomial meanings. -/
theorem trace_mod_two_iff_source_gcd_long
    (p : ℕ) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (cubicArray fixedArray : List ℤ)
    (remainder : Polynomial (ZMod p))
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        Cryptopals.SchoofTorsionRing.cubic a b)
    (fixedRepresentation :
      fromCoefficients (castCoefficients p fixedArray) = remainder - X)
    (sameRemainder : remainder %
        (Cryptopals.SchoofTorsionRing.cubic a b) =
      (X ^ p : Polynomial (ZMod p)) %
        (Cryptopals.SchoofTorsionRing.cubic a b)) :
    ((p : ℤ) + 1 - (Nat.card (shortCurve a b).Point : ℤ)) % 2 = 0 ↔
      1 < (sourceMonicGcd p fixedArray cubicArray).length := by
  have cubicNonzero :
      fromCoefficients (castCoefficients p cubicArray) ≠ 0 := by
    rw [cubicRepresentation]
    exact (Cryptopals.SchoofTorsionRing.cubic_monic a b).ne_zero
  have lengthBridge := source_gcd_length_iff_positive_degree
    p fixedArray cubicArray cubicNonzero
  rw [cubicRepresentation, fixedRepresentation] at lengthBridge
  exact (trace_mod_two_iff_remainder_gcd_degree p large a b
    remainder sameRemainder).trans lengthBridge.symm

end Cryptopals.SchoofTwoTorsion
