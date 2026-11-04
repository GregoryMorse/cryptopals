import SEAElkiesConstructedImageWork
import SchoofPointRuntime

set_option autoImplicit false

/-! The generated scan entry has canonical bounded points, a valid
arithmetic state and the constructor's empty certified-unit cache.
These are output theorems, not assumptions on a favorable initial state. -/
namespace Cryptopals.SEAElkiesFreshImageRuntime

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SEAElkiesSeedImageWork SEAElkiesOriginalImageInputs

theorem seed_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial storedX : List Int) (xReady : csharp=false → normalizeFieldArray p storedX=storedX)
    (root : Option (List Int))
    (rootReady : ∀ values, root=some values → csharp=false → normalizeFieldArray p values=values)
    (state : State) : PointCanonical p (seed csharp p initial storedX root state).value := by
  let x := SchoofFrobeniusWork.xRead csharp p initial storedX state
  have xn : normalizeFieldArray p x.value=x.value := by
    cases host : csharp with
    | false => simpa only [x,SchoofFrobeniusWork.xRead,host,Bool.false_eq_true,↓reduceIte] using xReady host
    | true =>
        dsimp only [x]
        rw [host]
        exact reduce_canonical true p (Fact.out : Nat.Prime p).pos initial [0,1] state
  exact ⟨⟨xn,rfl⟩,SEAElkiesOrdinateRead.execute_canonical csharp p initial root rootReady x.state,
    ⟨SchoofCachedPowerWork.one_normalized p,rfl⟩⟩

theorem frame_canonical (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic storedX storedF : List Int)
    (xReady : csharp=false → normalizeFieldArray p storedX=storedX)
    (root : Option (List Int))
    (rootReady : ∀ values, root=some values → csharp=false → normalizeFieldArray p values=values)
    (state : State) :
    let result := SEAElkiesSeedImageWork.execute csharp p field initial cubic storedX storedF root state
    PointCanonical p result.value.1 ∧ PointCanonical p result.value.2 := by
  exact ⟨seed_canonical csharp p initial storedX xReady root rootReady state,
    image_canonical csharp p field initial cubic storedX storedF root _⟩

theorem returned_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) (images : Images)
    (returned : (SEAElkiesConstructedImageWork.execute csharp p a b low lead nonzero root).value=some images) :
    PointCanonical p images.1 ∧ PointCanonical p images.2 := by
  let initial := SchoofModulusConstructionWork.low p low lead nonzero
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial (cubic a b) a root
  let actual := SEAElkiesSeedImageWork.execute csharp p p initial (cubic a b)
    prepared.x (SEAElkiesPreparedImageWork.cachedCubic prepared.state) prepared.root prepared.state
  have xReady : csharp=false → normalizeFieldArray p prepared.x=prepared.x := by
    intro host
    subst csharp
    cases root <;> exact reduce_canonical false p (Fact.out : Nat.Prime p).pos initial [0,1] SchoofPreparedInitializationWork.fresh
  have rootReady : ∀ values, prepared.root=some values → csharp=false → normalizeFieldArray p values=values := by
    intro values found host
    exact (SchoofPreparedInitializationWork.stored_root_ready csharp p (Fact.out : Nat.Prime p).pos
      initial (cubic a b) a root host values found).1
  change ((if prepared.accepted then _ else _) : SEAElkiesPreparedImageWork.Report).value=some images at returned
  by_cases accepted : prepared.accepted=true
  · rw [ite_eq_left accepted] at returned
    have same : actual.value=images := Option.some.inj returned
    rw [← same]
    exact frame_canonical csharp p p initial (cubic a b) prepared.x
      (SEAElkiesPreparedImageWork.cachedCubic prepared.state) xReady prepared.root rootReady prepared.state
  · rw [ite_eq_right accepted] at returned
    cases returned

noncomputable def context (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (positive : 0 < low.length) (root : Option (List Int)) :
    SchoofPointRuntime.Context p (height p a b low lead root) (width low root) where
  csharp := csharp
  initial := SchoofModulusConstructionWork.low p low lead nonzero
  cubic := cubic a b
  initialValid := SchoofModulusConstructionWork.low_canonical p low lead nonzero
  positive := by rw [SchoofModulusConstructionWork.low_length]; exact positive
  degreeBound := (normalized_low_bounds p a b low lead nonzero root).2.2.1
  within := field_within p a b low lead root
  cubicBound := raw_cubic_bounded p a b low lead root

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) : SchoofBinaryPowerWork.Step (Option Images) SchoofPointRuntime.Runtime :=
  let actual := SEAElkiesConstructedImageWork.execute csharp p a b low lead nonzero root
  ⟨actual.value,⟨actual.state,[]⟩,actual.cost⟩

theorem unit_cache_empty (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) : (execute csharp p a b low lead nonzero root).state.units=[] := rfl

theorem runtime_valid (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (positive : 0 < low.length) (root : Option (List Int)) :
    SchoofPointRuntime.Valid (context csharp p a b low lead nonzero positive root)
      (execute csharp p a b low lead nonzero root).state := by
  have closed := SEAElkiesConstructedImageWork.execute_closed csharp p a b low lead nonzero root
  exact ⟨closed.2.1,closed.2.2.1,SchoofUnitCacheInvariantWork.empty p _ _ _ _⟩

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (positive : 0 < low.length) (root : Option (List Int)) :
    (execute csharp p a b low lead nonzero root).cost+
      SchoofPointRuntime.statePotential (context csharp p a b low lead nonzero positive root)
        (execute csharp p a b low lead nonzero root).state ≤
      SEAElkiesConstructedImageWork.budget csharp p a b low lead root := by
  have closed := SEAElkiesConstructedImageWork.execute_closed csharp p a b low lead nonzero root
  change (SEAElkiesConstructedImageWork.execute csharp p a b low lead nonzero root).cost+
    potential (height p a b low lead root) (SchoofModulusConstructionWork.low p low lead nonzero).length
      (width low root) (SEAElkiesConstructedImageWork.execute csharp p a b low lead nonzero root).state ≤ _
  rw [SchoofModulusConstructionWork.low_length]
  exact closed.2.2.2

theorem returned_frame (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (low : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (root : Option (List Int)) (images : Images)
    (returned : (execute csharp p a b low lead nonzero root).value=some images) :
    (PointCanonical p images.1 ∧ PointBounded (height p a b low lead root) (width low root) images.1) ∧
      (PointCanonical p images.2 ∧ PointBounded (height p a b low lead root) (width low root) images.2) := by
  have canonical := returned_canonical csharp p a b low lead nonzero root images returned
  have bounded := (SEAElkiesConstructedImageWork.execute_closed csharp p a b low lead nonzero root).1
  change (SEAElkiesConstructedImageWork.execute csharp p a b low lead nonzero root).value=some images at returned
  rw [returned] at bounded
  exact ⟨⟨canonical.1,bounded.1⟩,⟨canonical.2,bounded.2⟩⟩

end Cryptopals.SEAElkiesFreshImageRuntime
