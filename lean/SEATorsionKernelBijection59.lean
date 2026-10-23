import SEAPrimeCyclicKernelExhaustive
import SchoofTraceCRT

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Injectivity of ell+1 actual prime cyclic kernels forces surjectivity
onto the rank-two torsion lines. Generators are first lifted into the
actual torsion subgroup; their cardinalities and the subgroup-map meaning
are proved, rather than supplied as an indexing certificate. -/
namespace Cryptopals.SEATorsionKernelBijection59

open SEAPrimeCyclicKernelExhaustive

variable {G : Type*} [AddCommGroup G]

def torsionGenerator (ell : Nat) (P : G) (order : addOrderOf P=ell) :
    AddSubgroup.torsionBy G (ell : Int) :=
  ⟨P,by
    change (ell : Int) • P=0
    rw [natCast_zsmul,← order,addOrderOf_nsmul_eq_zero]⟩

theorem torsion_generator_order (ell : Nat) (P : G) (order : addOrderOf P=ell) :
    addOrderOf (torsionGenerator ell P order)=ell := by
  have preserved := SchoofTraceCRT.add_order_preserved_by_injective_map
    (AddSubgroup.torsionBy G (ell : Int)).subtype
    (AddSubgroup.torsionBy G (ell : Int)).subtype_injective (torsionGenerator ell P order)
  exact preserved.symm.trans order

theorem torsion_generator_subgroup_map (ell : Nat) (P : G) (order : addOrderOf P=ell) :
    AddSubgroup.map (AddSubgroup.torsionBy G (ell : Int)).subtype
      (AddSubgroup.zmultiples (torsionGenerator ell P order)) = AddSubgroup.zmultiples P :=
  (AddSubgroup.torsionBy G (ell : Int)).subtype.map_zmultiples _

set_option linter.style.haveILetI false in
theorem torsion_generators_bijection {I : Type*} [Fintype I]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) (AddSubgroup.torsionBy G (ell : Int))]
    (coordinates : AddSubgroup.torsionBy G (ell : Int) ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (generators : I → G) (orders : ∀ i, addOrderOf (generators i)=ell)
    (injective : Function.Injective (fun i => AddSubgroup.zmultiples (generators i)))
    (card : Fintype.card I=ell+1) :
    ∃ e : I ≃ OrderEllSubgroups (AddSubgroup.torsionBy G (ell : Int)) ell,
      ∀ i, AddSubgroup.map (AddSubgroup.torsionBy G (ell : Int)).subtype (e i).val =
        AddSubgroup.zmultiples (generators i) := by
  classical
  let T := AddSubgroup.torsionBy G (ell : Int)
  letI : Fintype (OrderEllSubgroups T ell) := orderEllFintype ell coordinates
  let select : I → OrderEllSubgroups T ell := fun i =>
    ⟨AddSubgroup.zmultiples (torsionGenerator ell (generators i) (orders i)),
      (Nat.card_zmultiples _).trans (torsion_generator_order ell (generators i) (orders i))⟩
  have meaning (i : I) : AddSubgroup.map T.subtype (select i).val =
      AddSubgroup.zmultiples (generators i) := torsion_generator_subgroup_map ell (generators i) (orders i)
  have selectInjective : Function.Injective select := by
    intro i j equal
    apply injective
    have mapped := congrArg (fun H : OrderEllSubgroups T ell => AddSubgroup.map T.subtype H.val) equal
    exact (meaning i).symm.trans (mapped.trans (meaning j))
  have targetCard : Fintype.card (OrderEllSubgroups T ell)=ell+1 := by
    rw [Fintype.card_congr (projectiveKernelEquiv ell coordinates).symm]
    simp
  have bijective := (Fintype.bijective_iff_injective_and_card select).mpr
    ⟨selectInjective,card.trans targetCard.symm⟩
  exact ⟨Equiv.ofBijective select bijective,meaning⟩

end Cryptopals.SEATorsionKernelBijection59
