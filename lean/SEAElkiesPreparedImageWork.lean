import SEAElkiesSeedImageWork
import SchoofConstructedFrobeniusWork

set_option autoImplicit false

/-! Actual eager/lazy component initialization followed by seed/image
preparation. All prepared bounds and the cubic potential are generated.
Python's failed root check returns its reached state and cost. -/
namespace Cryptopals.SEAElkiesPreparedImageWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPairProductWork SEAElkiesSeedImageWork

def cachedCubic (state : State) : List Int := state.cubic.getD []

theorem cached_cubic_bounded (p height width : Nat) (state : State)
    (valid : BoundedState p height width state) : Bounded height width (cachedCubic state) := by
  cases found : state.cubic with
  | none =>
      simp only [cachedCubic,found,Option.getD_none]
      exact ⟨Nat.zero_le _,by intro cell member; cases member⟩
  | some value => simpa only [cachedCubic,found,Option.getD_some] using valid.2 value found

abbrev Report := SchoofBinaryPowerWork.Step (Option Images) State

def execute (csharp : Bool) (p : Nat) (initial cubic : List Int) (a : Int)
    (root : Option (List Int)) : Report :=
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  if prepared.accepted then
    let actual := SEAElkiesSeedImageWork.execute csharp p p initial cubic
      prepared.x (cachedCubic prepared.state) prepared.root prepared.state
    ⟨some actual.value,actual.state,prepared.cost+actual.cost+4⟩
  else ⟨none,prepared.state,prepared.cost+4⟩

def budget (csharp : Bool) (height degree width : Nat) : Nat :=
  SchoofPreparedInitializationWork.budget csharp height degree width+
    SEAElkiesSeedImageWork.budget csharp height degree width height+
      (if csharp then missBudget height degree width else 0)+4

def OptionBounded (height width : Nat) (value : Option Images) : Prop :=
  match value with
  | none => True
  | some images => PointBounded height width images.1 ∧ PointBounded height width images.2

theorem execute_closed (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial cubic : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width) (cubicBound : Bounded height width cubic)
    (a : Int) (aBound : a.natAbs.size ≤ height) (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values) :
    let result := execute csharp p initial cubic a root
    OptionBounded height width result.value ∧ BoundedState p height width result.state ∧
      Correct p initial cubic result.state ∧
      result.cost+potential height initial.length width result.state ≤ budget csharp height initial.length width := by
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  let actual := SEAElkiesSeedImageWork.execute csharp p p initial cubic
    prepared.x (cachedCubic prepared.state) prepared.root prepared.state
  have built := SchoofPreparedInitializationWork.execute_closed csharp p height width
    (Fact.out : Nat.Prime p).one_lt within initial cubic initialValid degreeBound wide cubicBound a aBound root rootBound
  have correct := SchoofPreparedInitializationWork.execute_correct csharp p initial cubic initialValid a root
  have frame := SEAElkiesSeedImageWork.execute_closed csharp p p height width height
    (Fact.out : Nat.Prime p).one_lt within (Nat.size_le.mpr within) initial cubic
    prepared.x (cachedCubic prepared.state) initialValid degreeBound wide cubicBound built.1
    (cached_cubic_bounded p height width prepared.state built.2.2.2.1) prepared.root built.2.2.1 prepared.state built.2.2.2.1
  have frameCorrect := SEAElkiesSeedImageWork.execute_correct csharp p p initial cubic
    prepared.x (cachedCubic prepared.state) initialValid prepared.root prepared.state correct
  have initCost : prepared.cost ≤ SchoofPreparedInitializationWork.budget csharp height initial.length width := built.2.2.2.2
  have initPotential : potential height initial.length width prepared.state=
      if csharp then missBudget height initial.length width else 0 :=
    SchoofConstructedFrobeniusWork.initialization_potential csharp p height initial.length width initial cubic a root
  unfold execute
  dsimp only
  by_cases accepted : prepared.accepted=true
  · rw [ite_eq_left accepted]
    refine ⟨⟨frame.1,frame.2.1⟩,frame.2.2.1,frameCorrect,?_⟩
    have fc : actual.cost+potential height initial.length width actual.state ≤
        SEAElkiesSeedImageWork.budget csharp height initial.length width height+
          potential height initial.length width prepared.state := frame.2.2.2
    rw [initPotential] at fc
    change prepared.cost+actual.cost+4+potential height initial.length width actual.state ≤ _
    unfold budget
    omega
  · rw [ite_eq_right accepted]
    refine ⟨True.intro,built.2.2.2.1,correct,?_⟩
    change prepared.cost+4+potential height initial.length width prepared.state ≤ _
    rw [initPotential]
    unfold budget
    omega

theorem accepted_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial) (a : Int) (root : Option (List Int)) :
    (execute csharp p initial cubic a root).value.isSome=true ↔
      csharp=true ∨ ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p initial cubic raw := by
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  have classification := SchoofConstructedFrobeniusWork.initialization_acceptance_iff csharp p initial cubic initialValid a root
  change prepared.accepted=true ↔ _ at classification
  change ((if prepared.accepted then _ else _) : Report).value.isSome=true ↔ _
  by_cases accepted : prepared.accepted=true
  · rw [ite_eq_left accepted]
    exact ⟨fun _ => classification.mp accepted,fun _ => rfl⟩
  · rw [ite_eq_right accepted]
    constructor
    · intro impossible; cases impossible
    · intro law; exact False.elim (accepted (classification.mpr law))

theorem rejected_prefix (csharp : Bool) (p : Nat) (initial cubic : List Int)
    (a : Int) (root : Option (List Int))
    (rejected : (SchoofPreparedInitializationWork.execute csharp p initial cubic a root).accepted=false) :
    execute csharp p initial cubic a root=
      ⟨none,(SchoofPreparedInitializationWork.execute csharp p initial cubic a root).state,
        (SchoofPreparedInitializationWork.execute csharp p initial cubic a root).cost+4⟩ := by
  simp only [execute,rejected,Bool.false_eq_true,↓reduceIte]

variable {K : Type*} [Field K]

theorem cached_cubic_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (x : K)
    (initial cubic : List Int) (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (state : State) (ready : state.cubic.isSome=true) (correct : Correct p initial cubic state) :
    SchoofPairPowerMeaning.polyAt p hom x (cachedCubic state)=SchoofPairPowerMeaning.polyAt p hom x cubic := by
  cases found : state.cubic with
  | none => simp only [found,Option.isSome_none] at ready; cases ready
  | some value =>
      simp only [cachedCubic,found,Option.getD_some]
      unfold SchoofPairPowerMeaning.polyAt
      rw [(correct.2 value found).2,SchoofPairPowerMeaning.remainder_at p hom x initial modulusRoot]

theorem execute_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (odd : p%2=1)
    (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int) (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0) (a : Int) (root : Option (List Int))
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p initial cubic raw)
    (rootMeaning : ∀ raw, root=some raw → SchoofPairPowerMeaning.polyAt p hom x raw=y)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic) :
    ∃ images, (execute csharp p initial cubic a root).value=some images ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.1=⟨x,y,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.2=⟨x^p,y^p,1⟩ := by
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  let actual := SEAElkiesSeedImageWork.execute csharp p p initial cubic
    prepared.x (cachedCubic prepared.state) prepared.root prepared.state
  have correct := SchoofPreparedInitializationWork.execute_correct csharp p initial cubic initialValid a root
  have accepted : prepared.accepted=true :=
    (SchoofConstructedFrobeniusWork.initialization_acceptance_iff csharp p initial cubic initialValid a root).mpr (Or.inr rootLaw)
  have xAt : csharp=false → SchoofPairPowerMeaning.polyAt p hom x prepared.x=x := by
    intro host
    have value := congrArg (SchoofPairPowerMeaning.polyAt p hom x)
      (SchoofPreparedInitializationWork.stored_x_manual csharp p initial cubic initialValid a root host)
    exact value.trans (SEAElkiesImageMeaning.reduced_x_at p hom x initial initialValid modulusRoot)
  have fAt : csharp=false → SchoofPairPowerMeaning.polyAt p hom x (cachedCubic prepared.state)=
      SchoofPairPowerMeaning.polyAt p hom x cubic := by
    intro host
    subst csharp
    exact cached_cubic_at p hom x initial cubic modulusRoot prepared.state
      (SchoofConstructedFrobeniusWork.eager_cubic_ready p initial cubic a root) correct
  have meaning := SEAElkiesSeedImageWork.execute_at csharp p p hom x y initial cubic
    prepared.x (cachedCubic prepared.state) initialValid modulusRoot xAt fAt prepared.root
    (fun values found host => SchoofPreparedInitializationWork.stored_root_ready csharp p
      (Fact.out : Nat.Prime p).pos initial cubic a root host values found)
    (SchoofConstructedFrobeniusWork.prepared_root_meaning csharp p hom x y initial cubic initialValid modulusRoot a root rootMeaning)
    odd curve prepared.state correct
  refine ⟨actual.value,?_,meaning⟩
  change ((if prepared.accepted then _ else _) : Report).value=some actual.value
  rw [ite_eq_left accepted]

end Cryptopals.SEAElkiesPreparedImageWork
