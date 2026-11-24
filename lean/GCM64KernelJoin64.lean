import GCM64ControllerRows

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

namespace Cryptopals.GCM64KernelJoin64

/-- The packed free-column vectors computed after a controller row append
    span exactly the simultaneous kernel of the old equations and the new
    field-linear effect. This includes zero rows and rank-deficient systems. -/
theorem appended_computed_basis_exact (rows : List Nat) (tweak : Nat) :
    Submodule.span (ZMod 2)
      (Set.range (fun index :
          Fin (GCM64CandidateBasis.count (GCM64ControllerRows.append rows tweak)) =>
        GF128Rabin.wordToField
          (GCM64CandidateBasis.vectors
            (GCM64ControllerRows.append rows tweak) index))) =
      LinearMap.ker
        ((GCM64CandidateBasis.equations rows).prod
          (GCM64RankRefinement.keyEffect tweak)) := by
  rw [GCM64CandidateBasis.computed_spans,
    GCM64ControllerRows.appended_kernel]

/-- The number of computed free-column vectors is the exact dimension of
    the joint kernel, including the full-rank zero-dimensional case. -/
theorem appended_computed_nullity (rows : List Nat) (tweak : Nat) :
    GCM64CandidateBasis.count (GCM64ControllerRows.append rows tweak) =
      Module.finrank (ZMod 2)
        (LinearMap.ker
          ((GCM64CandidateBasis.equations rows).prod
            (GCM64RankRefinement.keyEffect tweak))) := by
  rw [GCM64CandidateBasis.count_eq_nullity,
    GCM64ControllerRows.appended_kernel]

end Cryptopals.GCM64KernelJoin64
