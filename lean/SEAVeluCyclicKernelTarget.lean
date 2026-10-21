import SEAVeluNewtonPolynomial
import SEAElkiesCyclicKernel

set_option autoImplicit false

/-! The host's high-coefficient Vélu check is the finite cyclic
kernel's root-sum target, not merely a polynomial recurrence. -/
namespace Cryptopals.SEAVeluCyclicKernelTarget

open Polynomial SEAVeluNewtonPolynomial SEAElkiesCyclicKernel
open SEAVeluNewtonThree

theorem kernel_roots_product
    {F : Type*} [Field F] (roots : List F) :
    kernelRoots roots = (roots.map fun u => X - C u).prod := by
  induction roots with
  | nil => simp [kernelRoots]
  | cons u rest ih => simp [kernelRoots, ih]

theorem cyclic_kernel_list_product
    {G F : Type*} [AddMonoid G] [Field F]
    (abscissa : G → F) (point : G) (d : ℕ) :
    kernelRoots ((Finset.univ.toList : List (Fin d)).map
        fun i => abscissa (halfPoint point d i)) =
      cyclicKernel abscissa point d := by
  classical
  rw [kernel_roots_product, List.map_map]
  exact (Finset.prod_map_toList Finset.univ
    (fun i : Fin d => X - C (abscissa (halfPoint point d i)))).trans rfl

theorem cyclic_kernel_list_length
    {G F : Type*} [AddMonoid G] [Field F]
    (abscissa : G → F) (point : G) (d : ℕ) :
    ((Finset.univ.toList : List (Fin d)).map
        fun i => abscissa (halfPoint point d i)).length = d := by
  simp

theorem cyclic_kernel_target_from_coefficients
    {G F : Type*} [AddMonoid G] [Field F]
    (abscissa : G → F) (point : G) (d : ℕ) (a b : F) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => abscissa (halfPoint point d i)
    targetFromHead a b d
        ⟨if 1 ≤ d then (cyclicKernel abscissa point d).coeff (d - 1) else 0,
         if 2 ≤ d then (cyclicKernel abscissa point d).coeff (d - 2) else 0,
         if 3 ≤ d then (cyclicKernel abscissa point d).coeff (d - 3) else 0⟩ =
      (a - 5 * (6 * (roots.map (· ^ 2)).sum + 2 * a * d),
       b - 7 * (10 * (roots.map (· ^ 3)).sum +
         6 * a * roots.sum + 4 * b * d),
       roots.sum) := by
  classical
  dsimp only
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => abscissa (halfPoint point d i)
  have hproduct : kernelRoots roots = cyclicKernel abscissa point d :=
    cyclic_kernel_list_product abscissa point d
  have hlength : roots.length = d :=
    cyclic_kernel_list_length abscissa point d
  simpa only [leadingBelow, hlength, hproduct] using
    (polynomial_head_target a b roots)

end Cryptopals.SEAVeluCyclicKernelTarget
