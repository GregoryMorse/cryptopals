import SEAPrimeTorsionLineAction

set_option autoImplicit false

/-! Every order-ell subgroup of a rank-two prime-torsion module is
one of the projective lines indexed by the Atkin norm. -/
namespace Cryptopals.SEAPrimeCyclicKernelExhaustive

open SEAPrimeTorsionLineAction SEAPrimeCyclicSubgroups
open SEAPrimeProjectiveLines

set_option linter.style.haveILetI false in
theorem order_ell_subgroup_is_indexed
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (H : AddSubgroup G) (hcard : Nat.card H = ell) :
    ∃ s : Option (ZMod ell), torsionLine ell coordinates s = H := by
  haveI : Finite H := Nat.finite_of_card_ne_zero
    (hcard ▸ (Fact.out : Nat.Prime ell).ne_zero)
  haveI : Nontrivial H := Finite.one_lt_card_iff_nontrivial.mp
    (hcard ▸ (Fact.out : Nat.Prime ell).one_lt)
  obtain ⟨g, gNonzero⟩ : ∃ g : H, g ≠ 0 := exists_ne 0
  let x := (coordinates g.1) 0
  let y := (coordinates g.1) 1
  have pairNonzero : x ≠ 0 ∨ y ≠ 0 := by
    by_contra notNonzero
    have hx : x = 0 := (not_or.mp notNonzero).1 |> not_not.mp
    have hy : y = 0 := (not_or.mp notNonzero).2 |> not_not.mp
    have zeroCoords : coordinates g.1 = 0 := by
      funext i
      fin_cases i
      · exact hx
      · exact hy
    have zeroPoint : g.1 = 0 := coordinates.injective
      (by simpa using zeroCoords)
    exact gNonzero (Subtype.ext zeroPoint)
  let s := coordinate x y
  have lineEq : lineSubgroup x y =
      lineSubgroup (representative s).1 (representative s).2 := by
    obtain ⟨t, tNonzero, hx, hy⟩ := normalize x y pairNonzero
    exact (lineSubgroup_eq_iff_sameLine x y _ _ pairNonzero).mpr
      ⟨t, tNonzero, hx, hy⟩
  have subset : torsionLine ell coordinates s ≤ H := by
    intro v hv
    have pairMem : coordinatePair ell coordinates v ∈ lineSubgroup x y := by
      change coordinatePair ell coordinates v ∈
        lineSubgroup (representative s).1 (representative s).2 at hv
      rw [← lineEq] at hv
      exact hv
    obtain ⟨t, pairEq⟩ := pairMem
    have coordsEq : coordinates v = t • coordinates g.1 := by
      funext i
      fin_cases i
      · have first := congrArg Prod.fst pairEq
        simpa [coordinatePair, x, smul_eq_mul] using first
      · have second := congrArg Prod.snd pairEq
        simpa [coordinatePair, y, smul_eq_mul] using second
    have pointEq : v = t • g.1 := by
      apply coordinates.injective
      simpa using coordsEq
    rw [pointEq]
    exact ZMod.smul_mem g.2 t
  refine ⟨s, AddSubgroup.eq_of_le_of_card_ge subset ?_⟩
  rw [hcard, torsionLine_card]

abbrev OrderEllSubgroups (G : Type*) [AddCommGroup G]
    (ell : Nat) := {H : AddSubgroup G // Nat.card H = ell}

noncomputable def projectiveKernelEquiv
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    Option (ZMod ell) ≃ OrderEllSubgroups G ell :=
  Equiv.ofBijective
    (fun s => ⟨torsionLine ell coordinates s,
      torsionLine_card ell coordinates s⟩)
    (by
      constructor
      · intro s t same
        exact torsionLine_injective ell coordinates
          (congrArg Subtype.val same)
      · rintro ⟨H, hcard⟩
        obtain ⟨s, same⟩ :=
          order_ell_subgroup_is_indexed ell coordinates H hcard
        exact ⟨s, Subtype.ext same⟩)

@[simp] theorem projectiveKernelEquiv_apply
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (s : Option (ZMod ell)) :
    (projectiveKernelEquiv ell coordinates s).1 =
      torsionLine ell coordinates s := rfl

@[instance_reducible] noncomputable def orderEllFintype
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    Fintype (OrderEllSubgroups G ell) :=
  Fintype.ofEquiv _ (projectiveKernelEquiv ell coordinates)

/-- The projective product in the host-shaped Atkin premise is the
product over all actual order-ell cyclic kernels, exactly once. -/
theorem norm_reindex
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    [Fintype (OrderEllSubgroups G ell)]
    {R : Type*} [CommRing R]
    (eta : OrderEllSubgroups G ell → R) :
    (∏ s : Option (ZMod ell),
      (Polynomial.X - Polynomial.C
        (eta (projectiveKernelEquiv ell coordinates s)))) =
    ∏ H : OrderEllSubgroups G ell,
      (Polynomial.X - Polynomial.C (eta H)) := by
  classical
  apply Fintype.prod_equiv (projectiveKernelEquiv ell coordinates)
  intro s
  rfl

end Cryptopals.SEAPrimeCyclicKernelExhaustive
