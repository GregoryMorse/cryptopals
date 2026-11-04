import SEAElkiesInitialDomain
import SEAElkiesRetryUniformBudget

set_option autoImplicit false
set_option Elab.async false

/-! The wrapper's one initial constructor followed by the actual eager
recursive scan. Normalization and initialization are charged once, before
the tree. The complete bound depends only on the raw original inputs;
accepted membership or a favorable split transcript is not a cost premise. -/
namespace Cryptopals.SEAElkiesInitializedRetry

open SEAElkiesInitialDomain SEAElkiesOriginalImageInputs SEAElkiesEagerTreeWork
open SchoofPreparedStartContracts SchoofPartialRetryWork

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
variable (level : 3 ≤ ell) (positive : 0 < low.length)

structure Report where
  answer : Option Nat
  cost : Nat
  retained : Nat
  visited : Nat

noncomputable def execute (field : 3 < p)
    (screens : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) : Report :=
  let ctx := context csharp p a b low positive
  let input := inputs csharp p a b low ell level positive
  let initial := node csharp p a b low positive field screens
  let result := SEAElkiesEagerRetryWork.execute ctx input initial
  ⟨result.answer,SchoofModulusConstructionWork.cost csharp p low 1 (leading_nonzero p)+
    initial.val.prepared.cost+work result.tree+6,
    SchoofPartialRetryWork.retained nodePotential result.tree,SchoofPartialRetryWork.visited result.tree⟩

noncomputable def budget : Nat :=
  let ctx := context csharp p a b low positive
  let input := inputs csharp p a b low ell level positive
  SchoofModulusConstructionWork.budget csharp (height p a b low 1 none) (width low none)+
    initialBudget ctx+(4*low.length-1)*SEAElkiesRetryUniformBudget.uniformBudget ctx input+6

theorem complete_cost (field : 3 < p)
    (screens : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) :
    (execute csharp p a b ell low level positive field screens).cost+
      (execute csharp p a b ell low level positive field screens).retained ≤ budget csharp p a b ell low level positive := by
  let ctx := context csharp p a b low positive
  let input := inputs csharp p a b low ell level positive
  let initial := node csharp p a b low positive field screens
  have normal := SchoofModulusConstructionWork.cost_bound csharp p (height p a b low 1 none) (width low none)
    (field_within p a b low 1 none) low 1 (leading_nonzero p) (original_modulus_bounded p a b low 1 none)
  have first := initialization_paid csharp p a b low positive
  have later := SEAElkiesRetryUniformBudget.unsigned_complete_cost ctx input initial (unsigned csharp p a b low positive)
  change initial.val.prepared.cost+nodePotential initial ≤ initialBudget ctx at first
  have degree := degree_preserved csharp p a b low positive
  change initial.val.context.initial.length=low.length at degree
  rw [degree] at later
  change _ ≤ _ at normal
  change SchoofModulusConstructionWork.cost csharp p low 1 (leading_nonzero p)+initial.val.prepared.cost+
    work (SEAElkiesEagerRetryWork.execute ctx input initial).tree+6+
    retained nodePotential (SEAElkiesEagerRetryWork.execute ctx input initial).tree ≤ _
  change _ ≤ SchoofModulusConstructionWork.budget csharp (height p a b low 1 none) (width low none)+
    initialBudget ctx+(4*low.length-1)*SEAElkiesRetryUniformBudget.uniformBudget ctx input+6
  omega

theorem returned_bound (field : 3 < p)
    (screens : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) (value : Nat)
    (returned : (execute csharp p a b ell low level positive field screens).answer=some value) : value < ell := by
  exact (SEAElkiesEagerRetryWork.execute (context csharp p a b low positive)
    (inputs csharp p a b low ell level positive) (node csharp p a b low positive field screens)).bounded value returned

theorem visited_bound (field : 3 < p)
    (screens : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) :
    (execute csharp p a b ell low level positive field screens).visited ≤ 4*low.length-1 := by
  let ctx := context csharp p a b low positive
  let input := inputs csharp p a b low ell level positive
  let initial := node csharp p a b low positive field screens
  change SchoofPartialRetryWork.visited (SEAElkiesEagerRetryWork.execute ctx input initial).tree ≤ _
  have actual := SEAElkiesEagerRetryWork.visited_bound ctx input initial
  have weight : nodeWeight initial=2*low.length := by
    change SchoofConstructedChildMeasure.weight (child csharp p a b low positive)=_
    unfold SchoofConstructedChildMeasure.weight
    rw [unsigned,SchoofPreparedRootTransport.component_weight]
    simp only [Option.isNone_none,ite_true]
    change (context csharp p a b low positive).initial.length*2=2*low.length
    rw [degree_preserved]
    omega
  simpa only [weight,← Nat.mul_assoc,show 2*2=4 from rfl] using actual

end Cryptopals.SEAElkiesInitializedRetry
