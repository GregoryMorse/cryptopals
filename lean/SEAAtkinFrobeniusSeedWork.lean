import SEAAtkinComposeWork
import SEAQuotientPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! Original monic input and the actual freshly constructed quotient
power seed. No reciprocal or Frobenius polynomial is supplied as a
certificate; both are produced by executed constructor/power models. -/
namespace Cryptopals.SEAAtkinFrobeniusSeedWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork SchoofModularProductWork

structure Input (p : Nat) where
  initial : List Int
  canonical : Canonical p initial
  large : 2 ≤ initial.length

structure Runtime where
  powers : List (List Int)
  cache : Cache

def BoundedRuntime (p width : Nat) (state : Runtime) : Prop :=
  0<state.powers.length ∧ (∀ values∈state.powers,Bounded p.size width values) ∧ StateBound p width state.cache

def x : List Int := [0,1]

theorem x_bound (p width : Nat) [Fact (Nat.Prime p)] (large : 2≤width) : Bounded p.size width x := by
  have size : 1≤p.size := Nat.size_pos.mpr (Fact.out : Nat.Prime p).pos
  refine ⟨by simp only [x,List.length_cons,List.length_nil]; omega,?_⟩
  intro value member
  simp only [x,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with zero | one
  · subst value; simp
  · subst value; simpa only [Int.natAbs_one,Nat.size_one] using size

structure Report where
  state : Runtime
  cost : Nat

noncomputable def compute (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) : Report :=
  let before := SEAQuotientConstructionWork.execute host p input.initial
  let powered := SEAQuotientPowerWork.power host p input.initial p x before.cache
  ⟨⟨[powered.value],powered.state⟩,before.cost+SEAQuotientPowerWork.cost host p input.initial p x before.cache+4⟩

def budget (host : Bool) (p degree : Nat) : Nat :=
  SEAQuotientConstructionWork.budget p.size degree+SEAQuotientPowerWork.budget host p.size degree degree p.size+4

theorem bounded (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    BoundedRuntime p input.initial.length (compute host p input).state := by
  have before := SEAQuotientConstructionWork.cache_from_input host p input.initial.length input.initial (by have := input.large; omega)
  have powered := SEAQuotientPowerWork.loop_closed host p p.size input.initial.length p.size (Nat.lt_size_self p)
    input.initial input.canonical (Nat.le_refl _) (by have := input.large; omega) p (Nat.le_refl _) x _
    (x_bound p input.initial.length input.large) before.1
  refine ⟨by simp [compute],?_,powered.2.2.1⟩
  intro values member
  have same := List.mem_singleton.mp member
  subst values
  exact powered.1

theorem reciprocal (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    Reciprocal p input.initial (compute host p input).state.cache :=
  SEAQuotientPowerWork.reciprocal_preserved host p input.initial p x _
    (SEAQuotientConstructionWork.cache_from_input host p input.initial.length input.initial (by have := input.large; omega)).2

theorem power_normalized (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    ∀ values∈(compute host p input).state.powers,normalizeFieldArray p values=values := by
  intro values member
  have same := List.mem_singleton.mp member
  subst values
  exact SEAQuotientPowerWork.value_normalized host p input.initial p x _

theorem length_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) : (compute host p input).state.powers.length=1 := rfl

theorem complete_cost (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    (compute host p input).cost≤budget host p input.initial.length := by
  have before := SEAQuotientConstructionWork.complete_cost host p p.size (Nat.lt_size_self p) input.initial input.canonical
  have cache := SEAQuotientConstructionWork.cache_from_input host p input.initial.length input.initial (by have := input.large; omega)
  have powered := SEAQuotientPowerWork.complete_cost host p p.size input.initial.length p.size (Nat.lt_size_self p)
    input.initial input.canonical (Nat.le_refl _) (by have := input.large; omega) p (Nat.le_refl _) x _
    (x_bound p input.initial.length input.large) cache.1
  exact Nat.add_le_add_right (Nat.add_le_add before powered) 4

end Cryptopals.SEAAtkinFrobeniusSeedWork
