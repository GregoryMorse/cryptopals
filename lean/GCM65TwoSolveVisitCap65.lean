import PackedAffineWork

set_option autoImplicit false

/-! Specialize the proved packed affine elimination visit bound to the
homogeneous and affine 2,176-by-2,176 systems actually constructed by
Challenge 65. This counts mathematical loop visits, not the bit cost of
Python int or C# BigInteger operations. -/
namespace Cryptopals.GCM65TwoSolveVisitCap65

open PackedAffineUnique65 PackedAffineLength65 PackedAffineWork

theorem homogeneous_visit_cap :
    visits 2176 matrix (fun _ : Fin 2176 => 0) ≤ 14215808 := by
  have bound := complete_visit_bound 2176 matrix (fun _ : Fin 2176 => 0)
  norm_num at bound ⊢
  exact bound

theorem affine_visit_cap :
    visits 2176 matrix (values lengthTarget) ≤ 14215808 := by
  have bound := complete_visit_bound 2176 matrix (values lengthTarget)
  norm_num at bound ⊢
  exact bound

theorem two_solves_visit_cap :
    visits 2176 matrix (fun _ : Fin 2176 => 0) +
      visits 2176 matrix (values lengthTarget) ≤ 28431616 := by
  have h := homogeneous_visit_cap
  have a := affine_visit_cap
  omega

end Cryptopals.GCM65TwoSolveVisitCap65
