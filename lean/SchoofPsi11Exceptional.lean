import SchoofPsi11ClassicalFinal
import SchoofPsi7Exceptional

/-! The first exceptional branch for the eleventh division polynomial:
    a classical Ψ₁₁ root cannot be a vertical point of a smooth curve. -/
namespace Cryptopals.SchoofPsi11Exceptional

open Cryptopals.SchoofTorsionRing
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofPsi7Exceptional
open Cryptopals.SchoofPsi5Initial
open Cryptopals.SchoofPsi7Initial
open Polynomial

theorem psi5_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x =
      (3 * x ^ 2 + a) ^ 6 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  let d := W.Ψ₂Sq.eval x
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let r := (W.preΨ (5 : ℤ)).eval x
  have dEq : d = 0 := by
    rw [show d = W.Ψ₂Sq.eval x by rfl, shortCurve_psi2Squared]
    simp [cubic, curve]
  have pEq : p = 3 * x * d - (3 * x ^ 2 + a) ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi3_tangent_relation a b)
    simpa [p, d] using h
  have qEq : q = 2 * (3 * x ^ 2 + a) * p - d ^ 2 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi4_tangent_relation a b)
    simpa [q, p, d] using h
  have rEq : r = q * d ^ 2 - p ^ 3 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi5_identity a b)
    simpa [r, q, d, p] using h
  rw [show (W.preΨ (5 : ℤ)).eval x = r by rfl, rEq, qEq, pEq, dEq]
  ring

theorem psi11_at_vertical
    {K : Type*} [Field K] (a b x : K)
    (curve : x ^ 3 + a * x + b = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (11 : ℤ)).eval x =
      -(3 * x ^ 2 + a) ^ 30 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have dEq : W.Ψ₂Sq.eval x = 0 := by
    rw [shortCurve_psi2Squared]
    simp [cubic, curve]
  have recurrence := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 5)
  have h : (W.preΨ (11 : ℤ)).eval x =
      (W.preΨ (7 : ℤ)).eval x *
        (W.preΨ (5 : ℤ)).eval x ^ 3 -
      W.preΨ₄.eval x * (W.preΨ (6 : ℤ)).eval x ^ 3 *
        (W.Ψ₂Sq.eval x) ^ 2 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_four,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared, Polynomial.eval_sub,
      Polynomial.eval_mul, Polynomial.eval_pow] using recurrence
  rw [h, psi7_at_vertical a b x curve,
    psi5_at_vertical a b x curve, dEq]
  ring

theorem psi11_root_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (11 : ℤ)).eval x = 0) :
    y ≠ 0 := by
  intro yZero
  subst y
  have curve : x ^ 3 + a * x + b = 0 := by
    have h := onCurve.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h.symm
  have tangent := vertical_tangent_nonzero a b x onCurve
  rw [psi11_at_vertical a b x curve] at root
  exact (pow_ne_zero 30 tangent) (neg_eq_zero.mp root)

theorem psi5_root_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x = 0) :
    y ≠ 0 := by
  intro yZero
  subst y
  have curve : x ^ 3 + a * x + b = 0 := by
    have h := onCurve.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h.symm
  have tangent := vertical_tangent_nonzero a b x onCurve
  rw [psi5_at_vertical a b x curve] at root
  exact (pow_ne_zero 6 tangent) root

theorem psi5_root_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have yNonzero := psi5_root_nonvertical a b x y onCurve root
  have dNonzero := psi2_nonzero_of_nonvertical a b x y onCurve
    twoNonzero yNonzero
  intro psi3Zero
  have h := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi5_identity a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow] at h
  have psi4Zero : W.preΨ₄.eval x = 0 := by
    rw [root, psi3Zero] at h
    have productZero : W.preΨ₄.eval x * W.Ψ₂Sq.eval x ^ 2 = 0 := by
      simpa [W] using h.symm
    exact (mul_eq_zero.mp productZero).resolve_right
      (pow_ne_zero 2 dNonzero)
  exact psi3_psi4_not_both_zero a b x y onCurve
    twoNonzero yNonzero psi3Zero psi4Zero

theorem psi5_root_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have pNonzero := psi5_root_psi3_nonzero a b x y onCurve
    twoNonzero root
  intro psi4Zero
  have h := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi5_identity a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow] at h
  rw [root, psi4Zero] at h
  have pCubeZero : W.Ψ₃.eval x ^ 3 = 0 := by
    simpa [W] using h.symm
  exact (pow_ne_zero 3 pNonzero) pCubeZero

theorem psi11_nonzero_at_psi5_root
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (fiveRoot :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (11 : ℤ)).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  have yNonzero := psi5_root_nonvertical a b x y onCurve fiveRoot
  have dNonzero := psi2_nonzero_of_nonvertical a b x y onCurve
    twoNonzero yNonzero
  have pNonzero := psi5_root_psi3_nonzero a b x y onCurve
    twoNonzero fiveRoot
  have qNonzero := psi5_root_psi4_nonzero a b x y onCurve
    twoNonzero fiveRoot
  have six := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_even_host a b 3)
  have sixAt : (W.preΨ (6 : ℤ)).eval x =
      -(W.Ψ₃.eval x * W.preΨ₄.eval x ^ 2) := by
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, one_pow, _root_.one_mul] at six
    rw [fiveRoot] at six
    simpa [W] using six
  have eleven := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 5)
  have elevenAt : (W.preΨ (11 : ℤ)).eval x =
      W.preΨ₄.eval x *
        (W.Ψ₃.eval x * W.preΨ₄.eval x ^ 2) ^ 3 *
        W.Ψ₂Sq.eval x ^ 2 := by
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_four,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, _root_.mul_one] at eleven
    rw [fiveRoot, sixAt] at eleven
    have dEq : W.Ψ₂Sq.eval x = 4 * (cubic a b).eval x := by
      rw [shortCurve_psi2Squared]
      simp
    rw [dEq]
    simp only [Polynomial.eval_ofNat] at eleven
    convert eleven using 1
    ring
  rw [elevenAt]
  exact mul_ne_zero
    (mul_ne_zero qNonzero
      (pow_ne_zero 3 (mul_ne_zero pNonzero (pow_ne_zero 2 qNonzero))))
    (pow_ne_zero 2 dNonzero)

/-- A genuine eleventh-division root avoids the five-division denominator
    used by the 5P versus 6P addition test. -/
theorem psi11_root_psi5_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (11 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (5 : ℤ)).eval x ≠ 0 := by
  intro fiveRoot
  exact (psi11_nonzero_at_psi5_root a b x y onCurve
    twoNonzero fiveRoot) root

theorem psi7_root_psi6_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (sevenRoot :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (7 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (6 : ℤ)).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  let p := W.Ψ₃.eval x
  let q := W.preΨ₄.eval x
  let d := W.Ψ₂Sq.eval x
  let r := (W.preΨ (5 : ℤ)).eval x
  have pNonzero := psi7_root_psi3_nonzero a b x y onCurve
    twoNonzero sevenRoot
  have qNonzero := psi7_root_psi4_nonzero a b x y onCurve
    twoNonzero sevenRoot
  have h5 : r = q * d ^ 2 - p ^ 3 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi5_identity a b)
    simpa [r, q, d, p] using h
  have h7 : r * p ^ 3 - q ^ 3 * d ^ 2 = 0 := by
    have h := congrArg (fun f : Polynomial K => f.eval x)
      (classical_psi7_identity a b)
    simp only [Polynomial.eval_sub, Polynomial.eval_mul,
      Polynomial.eval_pow] at h
    simpa [r, q, d, p, sevenRoot] using h.symm
  intro sixRoot
  have h6 := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_even_host a b 3)
  have productZero : p * (r - q ^ 2) = 0 := by
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
      Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, one_pow, _root_.one_mul] at h6
    rw [sixRoot] at h6
    simpa [W, p, q, r] using h6.symm
  have h6' : r - q ^ 2 = 0 :=
    (mul_eq_zero.mp productZero).resolve_left pNonzero
  have h5' : r - q * d ^ 2 + p ^ 3 = 0 := by
    linear_combination h5
  have qFourthZero : q ^ 4 = 0 := by
    linear_combination -h7 + (p ^ 3 - q ^ 2) * h6' + q ^ 2 * h5'
  exact (pow_ne_zero 4 qNonzero) qFourthZero

/-- The sixth division denominator is also safe at an eleventh-division
    root. The recurrence first forces a seventh root, whose sixth factor
    is incompatible with the fifth and seventh recurrence identities. -/
theorem psi11_root_psi6_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (11 : ℤ)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (6 : ℤ)).eval x ≠ 0 := by
  let W := Cryptopals.SchoofTorsionRing.shortCurve a b
  intro sixRoot
  have fiveNonzero := psi11_root_psi5_nonzero a b x y onCurve
    twoNonzero root
  have h11 := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 5)
  have productZero : (W.preΨ (7 : ℤ)).eval x *
      (W.preΨ (5 : ℤ)).eval x ^ 3 = 0 := by
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_four,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, _root_.mul_one] at h11
    rw [root, sixRoot] at h11
    simpa [W] using h11.symm
  have sevenRoot : (W.preΨ (7 : ℤ)).eval x = 0 :=
    (mul_eq_zero.mp productZero).resolve_right
      (pow_ne_zero 3 fiveNonzero)
  exact (psi7_root_psi6_nonzero a b x y onCurve
    twoNonzero sevenRoot) sixRoot

theorem psi11_root_denominators_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (11 : ℤ)).eval x = 0) :
    y ≠ 0 ∧
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ≠ 0 ∧
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (5 : ℤ)).eval x ≠ 0 ∧
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (6 : ℤ)).eval x ≠ 0 := by
  have yNonzero := psi11_root_nonvertical a b x y onCurve root
  exact ⟨yNonzero,
    psi2_nonzero_of_nonvertical a b x y onCurve twoNonzero yNonzero,
    psi11_root_psi5_nonzero a b x y onCurve twoNonzero root,
    psi11_root_psi6_nonzero a b x y onCurve twoNonzero root⟩

end Cryptopals.SchoofPsi11Exceptional
