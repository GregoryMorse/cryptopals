import SEAElkiesOriginalImageInputs

set_option autoImplicit false

/-! Full one-image entry from the original signed modulus and curve.
Manual leading inversion/normalization and fresh initialization are
separate paid executions. Cost claims cover root-check rejection too. -/
namespace Cryptopals.SEAElkiesConstructedImageWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork
open SEAElkiesOriginalImageInputs

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) : SEAElkiesPreparedImageWork.Report :=
  let initial := SchoofModulusConstructionWork.low p low lead nonzero
  let actual := SEAElkiesPreparedImageWork.execute csharp p initial (cubic a b) a root
  ⟨actual.value,actual.state,SchoofModulusConstructionWork.cost csharp p low lead nonzero+actual.cost+4⟩

def budget (csharp : Bool) (p : Nat) (a b : Int) (low : List Int)
    (lead : Int) (root : Option (List Int)) : Nat :=
  let h := height p a b low lead root
  let w := width low root
  SchoofModulusConstructionWork.budget csharp h w+
    SEAElkiesPreparedImageWork.budget csharp h low.length w+4

theorem execute_closed (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) :
    let h := height p a b low lead root
    let w := width low root
    let initial := SchoofModulusConstructionWork.low p low lead nonzero
    let result := execute csharp p a b low lead nonzero root
    SEAElkiesPreparedImageWork.OptionBounded h w result.value ∧ BoundedState p h w result.state ∧
      Correct p initial (cubic a b) result.state ∧
      result.cost+potential h low.length w result.state ≤ budget csharp p a b low lead root := by
  let h := height p a b low lead root
  let w := width low root
  let initial := SchoofModulusConstructionWork.low p low lead nonzero
  let actual := SEAElkiesPreparedImageWork.execute csharp p initial (cubic a b) a root
  have bounds := normalized_low_bounds p a b low lead nonzero root
  have wide : 2 ≤ w := by have := width_at_least_four low root; dsimp only [w]; omega
  have call := SEAElkiesPreparedImageWork.execute_closed csharp p h w
    (field_within p a b low lead root) initial (cubic a b) bounds.1 bounds.2.2.1 wide
    (raw_cubic_bounded p a b low lead root) a (parameter_bits p a b low lead root).1 root
    (original_root_bounded p a b low lead root)
  have modulus := SchoofModulusConstructionWork.cost_bound csharp p h w
    (field_within p a b low lead root) low lead nonzero (original_modulus_bounded p a b low lead root)
  refine ⟨call.1,call.2.1,call.2.2.1,?_⟩
  have actualCost : actual.cost+potential h initial.length w actual.state ≤
      SEAElkiesPreparedImageWork.budget csharp h initial.length w := call.2.2.2
  have length : initial.length=low.length := bounds.2.1
  rw [length] at actualCost
  change SchoofModulusConstructionWork.cost csharp p low lead nonzero+actual.cost+4+
    potential h low.length w actual.state ≤
    SchoofModulusConstructionWork.budget csharp h w+SEAElkiesPreparedImageWork.budget csharp h low.length w+4
  omega

theorem accepted_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) :
    (execute csharp p a b low lead nonzero root).value.isSome=true ↔
      csharp=true ∨ ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p
        (SchoofModulusConstructionWork.low p low lead nonzero) (cubic a b) raw :=
  SEAElkiesPreparedImageWork.accepted_iff csharp p _ (cubic a b)
    (SchoofModulusConstructionWork.low_canonical p low lead nonzero) a root

theorem rejected_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int))
    (rejected : (SchoofPreparedInitializationWork.execute csharp p
      (SchoofModulusConstructionWork.low p low lead nonzero) (cubic a b) a root).accepted=false) :
    let prepared := SchoofPreparedInitializationWork.execute csharp p
      (SchoofModulusConstructionWork.low p low lead nonzero) (cubic a b) a root
    execute csharp p a b low lead nonzero root=
      ⟨none,prepared.state,SchoofModulusConstructionWork.cost csharp p low lead nonzero+prepared.cost+4+4⟩ := by
  dsimp only
  unfold execute
  dsimp only
  rw [SEAElkiesPreparedImageWork.rejected_prefix csharp p _ (cubic a b) a root rejected]
  simp only [Nat.add_assoc]

variable {K : Type*} [Field K]

theorem normalized_modulus_root (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x : K) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : (denote p (low++[lead])).eval₂ hom x=0) :
    (denote p (SchoofModulusConstructionWork.low p low lead nonzero++[1])).eval₂ hom x=0 := by
  have bridge := SchoofModulusConstructionWork.output_root_iff csharp p hom x low lead nonzero
  rw [SchoofModulusConstructionWork.output_encoding] at bridge
  exact bridge.mpr root

theorem cubic_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K) (a b : Int) :
    SchoofPairPowerMeaning.polyAt p hom x (cubic a b)=x^3+hom (a : ZMod p)*x+hom (b : ZMod p) := by
  simp only [SchoofPairPowerMeaning.polyAt,cubic,denote,castCoefficients,
    SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty,
    Polynomial.eval₂_add,Polynomial.eval₂_mul,Polynomial.eval₂_C,Polynomial.eval₂_X,
    Polynomial.eval₂_zero]
  norm_num
  ring

theorem execute_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : 3 < p)
    (hom : ZMod p →+* K) (x y : K) (a b : Int) (low : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (modulusRoot : (denote p (low++[lead])).eval₂ hom x=0) (root : Option (List Int))
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p
      (SchoofModulusConstructionWork.low p low lead nonzero) (cubic a b) raw)
    (rootMeaning : ∀ raw, root=some raw → SchoofPairPowerMeaning.polyAt p hom x raw=y)
    (curve : y*y=x^3+hom (a : ZMod p)*x+hom (b : ZMod p)) :
    ∃ images, (execute csharp p a b low lead nonzero root).value=some images ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.1=⟨x,y,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.2=⟨x^p,y^p,1⟩ := by
  have odd := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  have actual := SEAElkiesPreparedImageWork.execute_at csharp p odd hom x y _ (cubic a b)
    (SchoofModulusConstructionWork.low_canonical p low lead nonzero)
    (normalized_modulus_root csharp p hom x low lead nonzero modulusRoot) a root rootLaw rootMeaning
    (by rw [cubic_at]; exact curve)
  exact actual

theorem unsplit_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : 3 < p)
    (hom : ZMod p →+* K) (x y : K) (a b : Int) (low : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (modulusRoot : (denote p (low++[lead])).eval₂ hom x=0)
    (curve : y*y=x^3+hom (a : ZMod p)*x+hom (b : ZMod p)) :
    ∃ images, (execute csharp p a b low lead nonzero none).value=some images ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.1=⟨x,y,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.2=⟨x^p,y^p,1⟩ :=
  execute_at csharp p field hom x y a b low lead nonzero modulusRoot none
    (by intro raw impossible; cases impossible) (by intro raw impossible; cases impossible) curve

end Cryptopals.SEAElkiesConstructedImageWork
