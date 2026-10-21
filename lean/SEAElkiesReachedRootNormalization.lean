import SEAElkiesReachedTrajectory

set_option autoImplicit false

/-! Signed splits start with roots already reduced modulo their component
modulus. Factor children still need the host constructor's re-reduction. -/
namespace Cryptopals.SEAElkiesReachedRootNormalization

open Polynomial SchoofSplitTermination SEAElkiesReachedTrajectory

theorem rootNormalized_none {F : Type*} [Field F] (modulus : F[X]) :
    RootNormalized (⟨modulus, none⟩ : RuntimeComponent F) := by
  intro root selected
  cases selected

theorem rootNormalized_some {F : Type*} [Field F]
    (modulus root : F[X]) (reduced : root %ₘ modulus = root) :
    RootNormalized (⟨modulus, some root⟩ : RuntimeComponent F) := by
  intro selected selectedEq
  cases Option.some.inj selectedEq
  exact reduced

theorem signedRoot_reduced {F : Type*} [Field F]
    (modulus u inverse : F[X]) (monic : modulus.Monic) :
    let root := ((-u) * inverse) %ₘ modulus
    root %ₘ modulus = root ∧ (-root) %ₘ modulus = -root := by
  dsimp
  have degree := Polynomial.degree_modByMonic_lt ((-u) * inverse) monic
  have reduced := (Polynomial.modByMonic_eq_self_iff monic).2 degree
  exact ⟨reduced, by rw [Polynomial.neg_modByMonic, reduced]⟩

theorem signedSplit_children_normalized {F : Type*} [Field F]
    (modulus u v f inverse quotient : F[X])
    (monic : modulus.Monic)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    RootNormalized (RuntimeSplit.ofSignedRoot modulus u v f inverse quotient
      normZero certificate).left ∧
    RootNormalized (RuntimeSplit.ofSignedRoot modulus u v f inverse quotient
      normZero certificate).right := by
  obtain ⟨positive, negative⟩ := signedRoot_reduced modulus u inverse monic
  constructor
  · change RootNormalized
      (⟨modulus, some (((-u) * inverse) %ₘ modulus)⟩ : RuntimeComponent F)
    exact rootNormalized_some modulus _ positive
  · change RootNormalized
      (⟨modulus, some (-(((-u) * inverse) %ₘ modulus))⟩ : RuntimeComponent F)
    exact rootNormalized_some modulus _ negative

/-- A source-visible linear component uses the root remainder for its
    affine y value, including after a factor split inherits the old root. -/
noncomputable def normalizeComponent {F : Type*} [Field F]
    (component : RuntimeComponent F) : RuntimeComponent F :=
  ⟨component.modulus,
    component.yRoot.map (fun root => root %ₘ component.modulus)⟩

/-- Once the constructor's root remainder has been taken, another
normalization is definitionally the same runtime component. This lets a
normalized checked split feed the source retry controller at its exact
parent type. -/
theorem normalizeComponent_eq_of_rootNormalized
    {F : Type*} [Field F]
    (component : RuntimeComponent F)
    (normalized : RootNormalized component) :
    normalizeComponent component = component := by
  cases component with
  | mk modulus yRoot =>
      cases yRoot with
      | none => rfl
      | some root =>
          have reduced : root %ₘ modulus = root := normalized root rfl
          simp [normalizeComponent, reduced]

theorem normalizedComponent_rootNormalized {F : Type*} [Field F]
    (component : RuntimeComponent F) (monic : component.modulus.Monic) :
    RootNormalized (normalizeComponent component) := by
  cases selected : component.yRoot with
  | none =>
      simpa [normalizeComponent, selected] using
        rootNormalized_none component.modulus
  | some root =>
      have reduced : (root %ₘ component.modulus) %ₘ
          component.modulus = root %ₘ component.modulus :=
        (Polynomial.modByMonic_eq_self_iff monic).2
          (Polynomial.degree_modByMonic_lt root monic)
      simpa [normalizeComponent, selected] using
        rootNormalized_some component.modulus
          (root %ₘ component.modulus) reduced

theorem normalizeComponent_compatibleOver_iff
    {F E : Type*} [Field F] [Field E]
    (hom : F →+* E) (f : F[X])
    (component : RuntimeComponent F) (x y : E) :
    (normalizeComponent component).compatibleOver hom f x y ↔
      component.compatibleOver hom f x y := by
  cases selected : component.yRoot with
  | none =>
      simp [normalizeComponent, RuntimeComponent.compatibleOver, selected]
  | some root =>
      constructor
      · intro h
        obtain ⟨hx, hc, hr⟩ := h
        have evalEq := Polynomial.eval₂_modByMonic_eq_self_of_root
          (p := root) (q := component.modulus) hx
        refine ⟨hx, hc, ?_⟩
        simpa [normalizeComponent, selected, evalEq] using hr
      · intro h
        obtain ⟨hx, hc, hr⟩ := h
        have evalEq := Polynomial.eval₂_modByMonic_eq_self_of_root
          (p := root) (q := component.modulus) hx
        refine ⟨hx, hc, ?_⟩
        simpa [normalizeComponent, selected, evalEq] using hr

theorem normalizeComponent_rank_eq {F : Type*} [Field F]
    (component : RuntimeComponent F) :
    (normalizeComponent component).rank = component.rank := by
  cases selected : component.yRoot <;>
    simp [normalizeComponent, RuntimeComponent.rank,
      RuntimeComponent.shape, selected]

/-- Normalizing the root on each recursive factor/sign child preserves
    factor divisibility, decreasing rank, and coverage of geometric points. -/
noncomputable def normalizeSplit {F : Type*} [Field F]
    {f : F[X]} {parent : RuntimeComponent F}
    (split : RuntimeSplit f parent) :
    RuntimeSplit f (normalizeComponent parent) :=
  { left := normalizeComponent split.left
    right := normalizeComponent split.right
    leftDivides := split.leftDivides
    rightDivides := split.rightDivides
    leftSmaller := by
      simpa only [normalizeComponent_rank_eq] using split.leftSmaller
    rightSmaller := by
      simpa only [normalizeComponent_rank_eq] using split.rightSmaller
    coversOver := by
      intro K _ hom x y compatible
      have parentCompatible :=
        (normalizeComponent_compatibleOver_iff hom f parent x y).mp compatible
      rcases split.coversOver hom x y parentCompatible with left | right
      · exact Or.inl
          ((normalizeComponent_compatibleOver_iff hom f split.left x y).mpr left)
      · exact Or.inr
          ((normalizeComponent_compatibleOver_iff hom f split.right x y).mpr right) }

theorem normalizedSplit_children_roots
    {F : Type*} [Field F]
    {f : F[X]} {parent : RuntimeComponent F}
    (split : RuntimeSplit f parent)
    (leftMonic : split.left.modulus.Monic)
    (rightMonic : split.right.modulus.Monic) :
    RootNormalized (normalizeSplit split).left ∧
      RootNormalized (normalizeSplit split).right := by
  exact ⟨normalizedComponent_rootNormalized split.left leftMonic,
    normalizedComponent_rootNormalized split.right rightMonic⟩

end Cryptopals.SEAElkiesReachedRootNormalization
