import Mathlib.Tactic

set_option autoImplicit false

/-! The manual Tonelli-Shanks update used by both SEA implementations.
Every nonterminal update strictly lowers the remaining two-power order;
the root, residue and nonresidue invariants are preserved exactly. -/
namespace Cryptopals.SEATonelliStep59

variable {F : Type*} [Field F]

structure State (F : Type*) where
  root : F
  residue : F
  factor : F
  exponent : Nat

structure Invariant (value : F) (state : State F) : Prop where
  positive : 0 < state.exponent
  rootLaw : state.root^2=value*state.residue
  factorHalf : state.factor^(2^(state.exponent-1)) = -1
  residueHalf : state.residue^(2^(state.exponent-1)) = 1

def adjustment (state : State F) (index : Nat) : F :=
  state.factor^(2^(state.exponent-index-1))

def step (state : State F) (index : Nat) : State F :=
  let a := adjustment state index
  ⟨state.root*a,state.residue*a*a,a*a,index⟩

theorem square_power_succ (x : F) (n : Nat) :
    (x^(2^n))^2=x^(2^(n+1)) := by
  rw [← pow_mul,pow_succ]

theorem adjustment_half (state : State F) (index : Nat)
    (within : index < state.exponent)
    (half : state.factor^(2^(state.exponent-1)) = -1) :
    (adjustment state index)^(2^index) = -1 := by
  unfold adjustment
  rw [← pow_mul,← pow_add,show state.exponent-index-1+index=state.exponent-1 by omega]
  exact half

theorem least_index_half (state : State F) (index : Nat) (positive : 0 < index)
    (atIndex : state.residue^(2^index)=1)
    (first : state.residue^(2^(index-1))≠1) :
    state.residue^(2^(index-1)) = -1 := by
  have squared : (state.residue^(2^(index-1)))^2=(1:F)^2 := by
    rw [square_power_succ,show index-1+1=index by omega,atIndex,one_pow]
  exact ((sq_eq_sq_iff_eq_or_eq_neg).mp squared).resolve_left first

theorem step_root_law (value : F) (state : State F) (index : Nat)
    (rootLaw : state.root^2=value*state.residue) :
    (step state index).root^2=value*(step state index).residue := by
  dsimp only [step]
  rw [mul_pow,rootLaw]
  ring

theorem step_invariant (value : F) (state : State F) (valid : Invariant value state)
    (index : Nat) (positive : 0 < index) (within : index < state.exponent)
    (atIndex : state.residue^(2^index)=1)
    (first : state.residue^(2^(index-1))≠1) :
    Invariant value (step state index) := by
  have adjust := adjustment_half state index within valid.factorHalf
  have factorHalf : (adjustment state index*adjustment state index)^(2^(index-1)) = -1 := by
    rw [← pow_two,← pow_mul,show 2*2^(index-1)=2^index by
      rw [mul_comm,← pow_succ,show index-1+1=index by omega]]
    exact adjust
  refine ⟨positive,step_root_law value state index valid.rootLaw,factorHalf,?_⟩
  change (state.residue*adjustment state index*adjustment state index)^(2^(index-1))=1
  rw [show state.residue*adjustment state index*adjustment state index=
    state.residue*(adjustment state index*adjustment state index) by ring,mul_pow,
    least_index_half state index positive atIndex first,factorHalf,neg_one_mul,neg_neg]

theorem finished_root (value : F) (state : State F) (valid : Invariant value state)
    (finished : state.residue=1) : state.root^2=value := by
  rw [valid.rootLaw,finished,mul_one]

end Cryptopals.SEATonelliStep59
