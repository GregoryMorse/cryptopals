import SEAVeluNewtonThree
import Mathlib.Algebra.Polynomial.Reverse

set_option autoImplicit false

/-! The first three Newton-state cells are exactly the first three
coefficients of the reversed monic product of the kernel's linear
factors. This is the polynomial representation read by the host check. -/
namespace Cryptopals.SEAVeluNewtonPolynomial

open Polynomial SEAVeluNewtonThree

noncomputable def reverseKernel {F : Type*} [Field F] : List F → Polynomial F
  | [] => 1
  | u :: rest => (1 - C u * X) * reverseKernel rest

noncomputable def kernelRoots {F : Type*} [Field F] : List F → Polynomial F
  | [] => 1
  | u :: rest => (X - C u) * kernelRoots rest

theorem reverse_linear_factor
    {F : Type*} [Field F] (u : F) :
    (X - C u : Polynomial F).reverse = 1 - C u * X := by
  have h1 : (1 : Polynomial F).reverse = 1 := by
    rw [← Polynomial.C_1, Polynomial.reverse_C, Polynomial.C_1]
  have hx : (X : Polynomial F).reverse = 1 := by
    simpa only [mul_one, h1] using
      (Polynomial.reverse_X_mul (p := (1 : Polynomial F)))
  calc
    (X - C u : Polynomial F).reverse =
        (X + C (-u) : Polynomial F).reverse := by
          simp only [map_neg, sub_eq_add_neg]
    _ = X.reverse + C (-u) * X ^ X.natDegree :=
      Polynomial.reverse_add_C X (-u)
    _ = 1 - C u * X := by simp [hx, sub_eq_add_neg]

theorem reverse_kernel_eq
    {F : Type*} [Field F] (roots : List F) :
    reverseKernel roots = (kernelRoots roots).reverse := by
  induction roots with
  | nil =>
      rw [reverseKernel, kernelRoots, ← Polynomial.C_1,
        Polynomial.reverse_C, Polynomial.C_1]
  | cons u rest ih =>
      simp only [reverseKernel, kernelRoots,
        Polynomial.reverse_mul_of_domain, reverse_linear_factor]
      rw [ih]

theorem kernel_roots_monic
    {F : Type*} [Field F] (roots : List F) :
    (kernelRoots roots).Monic := by
  induction roots with
  | nil => simp [kernelRoots]
  | cons u rest ih =>
      simpa [kernelRoots] using (Polynomial.monic_X_sub_C u).mul ih

theorem kernel_roots_degree
    {F : Type*} [Field F] (roots : List F) :
    (kernelRoots roots).natDegree = roots.length := by
  induction roots with
  | nil => simp [kernelRoots]
  | cons u rest ih =>
      rw [kernelRoots, (Polynomial.monic_X_sub_C u).natDegree_mul
        (kernel_roots_monic rest), Polynomial.natDegree_X_sub_C, ih]
      simp only [List.length_cons, Nat.add_comm]

theorem reverse_kernel_coeff
    {F : Type*} [Field F] (roots : List F) (k : ℕ) :
    (reverseKernel roots).coeff k =
      if k ≤ roots.length then
        (kernelRoots roots).coeff (roots.length - k)
      else 0 := by
  rw [reverse_kernel_eq, Polynomial.coeff_reverse,
    kernel_roots_degree]
  split_ifs with h
  · rw [Polynomial.revAt_le h]
  · rw [Polynomial.revAt_eq_self_of_lt (by omega)]
    exact Polynomial.coeff_eq_zero_of_natDegree_lt
      (by rw [kernel_roots_degree]; omega)

theorem reverse_kernel_constant
    {F : Type*} [Field F] (roots : List F) :
    (reverseKernel roots).coeff 0 = 1 := by
  induction roots with
  | nil => simp [reverseKernel]
  | cons u rest ih =>
      simp only [reverseKernel, sub_mul, one_mul, coeff_sub,
        mul_assoc, coeff_C_mul, coeff_X_mul_zero, mul_zero, sub_zero]
      exact ih

theorem reverse_kernel_coeff_succ
    {F : Type*} [Field F] (u : F) (roots : List F) (n : ℕ) :
    (reverseKernel (u :: roots)).coeff (n + 1) =
      (reverseKernel roots).coeff (n + 1) -
        u * (reverseKernel roots).coeff n := by
  simp only [reverseKernel, sub_mul, one_mul, coeff_sub,
    mul_assoc, coeff_C_mul, coeff_X_mul]

theorem reverse_kernel_head
    {F : Type*} [Field F] (roots : List F) :
    (reverseKernel roots).coeff 1 = (fromRoots roots).first ∧
      (reverseKernel roots).coeff 2 = (fromRoots roots).second ∧
      (reverseKernel roots).coeff 3 = (fromRoots roots).third := by
  induction roots with
  | nil => simp [reverseKernel, fromRoots, Polynomial.coeff_one]
  | cons u rest ih =>
      rcases ih with ⟨hfirst, hsecond, hthird⟩
      have hzero := reverse_kernel_constant rest
      constructor
      · simpa [fromRoots, push, hfirst, hzero] using
          reverse_kernel_coeff_succ u rest 0
      constructor
      · simpa [fromRoots, push, hfirst, hsecond] using
          reverse_kernel_coeff_succ u rest 1
      · simpa [fromRoots, push, hsecond, hthird] using
          reverse_kernel_coeff_succ u rest 2

theorem reversed_kernel_newton_sums
    {F : Type*} [Field F] (roots : List F) :
    let q := reverseKernel roots;
    -(q.coeff 1) = roots.sum ∧
      (q.coeff 1) ^ 2 - 2 * q.coeff 2 =
        (roots.map (· ^ 2)).sum ∧
      -(q.coeff 1) * ((q.coeff 1) ^ 2 - 2 * q.coeff 2) -
          q.coeff 2 * (-(q.coeff 1)) - 3 * q.coeff 3 =
        (roots.map (· ^ 3)).sum := by
  obtain ⟨hfirst, hsecond, hthird⟩ := reverse_kernel_head roots
  obtain ⟨sfirst, ssecond, sthird⟩ := from_roots_newton_sums roots
  simp only [hfirst, hsecond, hthird]
  exact ⟨sfirst, ssecond, sthird⟩

/-- A monic kernel's `k`th coefficient below the leading term, with
missing coefficients zero-filled exactly as in the host code. -/
noncomputable def leadingBelow
    {F : Type*} [Field F] (roots : List F) (k : ℕ) : F :=
  if k ≤ roots.length then
    (kernelRoots roots).coeff (roots.length - k)
  else 0

/-- The three high coefficients read from the actual product polynomial
give the direct root-sum Vélu target, including degrees below three. -/
theorem polynomial_head_target
    {F : Type*} [Field F] (a b : F) (roots : List F) :
    targetFromHead a b roots.length
        ⟨leadingBelow roots 1, leadingBelow roots 2,
          leadingBelow roots 3⟩ =
      (a - 5 * (6 * (roots.map (· ^ 2)).sum +
          2 * a * roots.length),
        b - 7 * (10 * (roots.map (· ^ 3)).sum +
          6 * a * roots.sum + 4 * b * roots.length),
        roots.sum) := by
  have h1 : leadingBelow roots 1 = (reverseKernel roots).coeff 1 :=
    (reverse_kernel_coeff roots 1).symm
  have h2 : leadingBelow roots 2 = (reverseKernel roots).coeff 2 :=
    (reverse_kernel_coeff roots 2).symm
  have h3 : leadingBelow roots 3 = (reverseKernel roots).coeff 3 :=
    (reverse_kernel_coeff roots 3).symm
  rw [h1, h2, h3]
  obtain ⟨c1, c2, c3⟩ := reverse_kernel_head roots
  simp only [c1, c2, c3]
  exact target_from_roots a b roots

end Cryptopals.SEAVeluNewtonPolynomial
