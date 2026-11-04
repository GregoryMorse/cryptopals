import SEAElkiesImageMeaning

set_option autoImplicit false

/-! The seed point and the one image are separate source executions.
C# repeats X/Y getters inside the image; Python reads prepared attributes.
The entire arithmetic cache is threaded, with no chosen warm-cache premise. -/
namespace Cryptopals.SEAElkiesSeedImageWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPairProductWork

abbrev Point := SchoofProjective.Point Value
abbrev Images := Point × Point

def PointBounded (height width : Nat) (point : Point) : Prop :=
  BoundedValue height width point.x ∧ BoundedValue height width point.y ∧
    BoundedValue height width point.z

def PointCanonical (p : Nat) (point : Point) : Prop :=
  SchoofPairPowerWork.CanonicalValue p point.x ∧ SchoofPairPowerWork.CanonicalValue p point.y ∧
    SchoofPairPowerWork.CanonicalValue p point.z

def image (csharp : Bool) (p field : Nat) (initial cubic storedX storedF : List Int)
    (root : Option (List Int)) (state : State) : SchoofBinaryPowerWork.Step Point State :=
  if csharp then SEAElkiesCSharpImageWork.execute p field initial cubic root state
  else SEAElkiesPythonImageWork.execute p field initial storedX storedF root state

def imageBudget (csharp : Bool) (height degree width exponentBits : Nat) : Nat :=
  if csharp then SEAElkiesCSharpImageWork.budget height degree width exponentBits
  else SEAElkiesPythonImageWork.budget height degree width exponentBits

theorem image_closed (csharp : Bool) (p field height width exponentBits : Nat)
    (oneLt : 1 < p) (within : p < 2^height) (fieldBound : field.size ≤ exponentBits)
    (initial cubic storedX storedF : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (xBound : Bounded height width storedX)
    (fBound : Bounded height width storedF) (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let result := image csharp p field initial cubic storedX storedF root state
    PointBounded height width result.value ∧ BoundedState p height width result.state ∧
      result.cost+potential height initial.length width result.state ≤
        imageBudget csharp height initial.length width exponentBits+potential height initial.length width state := by
  cases csharp with
  | false =>
      obtain ⟨hx,hy,hz,hs⟩ := SEAElkiesPythonImageWork.output_bounded p field height width exponentBits
        oneLt within fieldBound initial storedX storedF initialValid degreeBound (by omega)
        xBound fBound root rootBound state valid
      have cost := SEAElkiesPythonImageWork.cost_bound p field height width exponentBits
        oneLt within fieldBound initial storedX storedF initialValid degreeBound (by omega)
        xBound fBound root rootBound state valid
      refine ⟨⟨hx,hy,hz⟩,hs,?_⟩
      change (SEAElkiesPythonImageWork.execute p field initial storedX storedF root state).cost+
        potential height initial.length width (SEAElkiesPythonImageWork.execute p field initial storedX storedF root state).state ≤ _
      rw [SEAElkiesPythonImageWork.potential_fixed]
      exact Nat.add_le_add_right cost _
  | true =>
      obtain ⟨hx,hy,hz,hs,cost⟩ := SEAElkiesCSharpImageWork.execute_closed p field height width exponentBits
        oneLt within fieldBound initial cubic initialValid degreeBound wide cubicBound root rootBound state valid
      exact ⟨⟨hx,hy,hz⟩,hs,cost⟩

theorem image_correct (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic storedX storedF : List Int) (initialValid : Canonical p initial)
    (root : Option (List Int)) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (image csharp p field initial cubic storedX storedF root state).state := by
  cases csharp
  · exact SEAElkiesPythonImageWork.state_correct p field initial cubic storedX storedF root state correct
  · exact SEAElkiesCSharpImageWork.state_correct p field initial cubic initialValid root state correct

theorem image_canonical (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic storedX storedF : List Int) (root : Option (List Int)) (state : State) :
    PointCanonical p (image csharp p field initial cubic storedX storedF root state).value := by
  cases csharp
  · exact SEAElkiesPythonImageWork.output_canonical p field initial storedX storedF root state
  · exact SEAElkiesCSharpImageWork.output_canonical p field initial cubic root state

def seed (csharp : Bool) (p : Nat) (initial storedX : List Int)
    (root : Option (List Int)) (state : State) : SchoofBinaryPowerWork.Step Point State :=
  let x := SchoofFrobeniusWork.xRead csharp p initial storedX state
  let y := SEAElkiesOrdinateRead.execute csharp p initial root x.state
  ⟨⟨(x.value,[]),y.value,SchoofPairPowerWork.one⟩,y.state,x.cost+y.cost+12⟩

def seedBudget (height degree width : Nat) : Nat :=
  reductionBudget height degree width+SEAElkiesOrdinateRead.budget height degree width+12

theorem seed_closed (csharp : Bool) (p height width : Nat)
    (oneLt : 1 < p) (within : p < 2^height)
    (initial storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (xBound : Bounded height width storedX) (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let result := seed csharp p initial storedX root state
    PointBounded height width result.value ∧ BoundedState p height width result.state ∧
      result.cost ≤ seedBudget height initial.length width := by
  let x := SchoofFrobeniusWork.xRead csharp p initial storedX state
  let y := SEAElkiesOrdinateRead.execute csharp p initial root x.state
  have hx := SchoofFrobeniusWork.x_read_closed csharp p height width oneLt within
    initial storedX initialValid degreeBound wide xBound state valid
  have hy := SEAElkiesOrdinateRead.execute_closed csharp p height width oneLt within
    initial initialValid degreeBound (by omega) root rootBound x.state hx.2.1
  have empty : Bounded height width [] := ⟨Nat.zero_le _,by intro cell member; cases member⟩
  refine ⟨⟨⟨hx.1,empty⟩,hy.1,SchoofPairPowerWork.one_bounded p height width oneLt within (by omega)⟩,hy.2.1,?_⟩
  change x.cost+y.cost+12 ≤ _
  have a : x.cost ≤ reductionBudget height initial.length width := hx.2.2
  have b : y.cost ≤ SEAElkiesOrdinateRead.budget height initial.length width := hy.2.2
  unfold seedBudget
  omega

theorem seed_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic storedX : List Int) (root : Option (List Int))
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (seed csharp p initial storedX root state).state := by
  have hx := SchoofFrobeniusWork.x_read_correct csharp p initial cubic storedX state correct
  exact SEAElkiesOrdinateRead.execute_correct csharp p initial cubic root _ hx

theorem seed_potential (csharp : Bool) (p height degree width : Nat)
    (initial storedX : List Int) (root : Option (List Int)) (state : State) :
    potential height degree width (seed csharp p initial storedX root state).state=
      potential height degree width state := by
  change potential height degree width
    (SEAElkiesOrdinateRead.execute csharp p initial root (SchoofFrobeniusWork.xRead csharp p initial storedX state).state).state=_
  rw [SEAElkiesOrdinateRead.execute_potential]
  cases csharp <;> rfl

def execute (csharp : Bool) (p field : Nat) (initial cubic storedX storedF : List Int)
    (root : Option (List Int)) (state : State) : SchoofBinaryPowerWork.Step Images State :=
  let first := seed csharp p initial storedX root state
  let next := image csharp p field initial cubic storedX storedF root first.state
  ⟨(first.value,next.value),next.state,first.cost+next.cost+4⟩

def budget (csharp : Bool) (height degree width exponentBits : Nat) : Nat :=
  seedBudget height degree width+imageBudget csharp height degree width exponentBits+4

theorem execute_closed (csharp : Bool) (p field height width exponentBits : Nat)
    (oneLt : 1 < p) (within : p < 2^height) (fieldBound : field.size ≤ exponentBits)
    (initial cubic storedX storedF : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (xBound : Bounded height width storedX)
    (fBound : Bounded height width storedF) (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    let result := execute csharp p field initial cubic storedX storedF root state
    PointBounded height width result.value.1 ∧ PointBounded height width result.value.2 ∧
      BoundedState p height width result.state ∧
      result.cost+potential height initial.length width result.state ≤
        budget csharp height initial.length width exponentBits+potential height initial.length width state := by
  let first := seed csharp p initial storedX root state
  let next := image csharp p field initial cubic storedX storedF root first.state
  have hf := seed_closed csharp p height width oneLt within initial storedX initialValid
    degreeBound wide xBound root rootBound state valid
  have hn := image_closed csharp p field height width exponentBits oneLt within fieldBound
    initial cubic storedX storedF initialValid degreeBound wide cubicBound xBound fBound root rootBound first.state hf.2.1
  refine ⟨hf.1,hn.1,hn.2.1,?_⟩
  have cf : first.cost ≤ seedBudget height initial.length width := hf.2.2
  have cn : next.cost+potential height initial.length width next.state ≤
      imageBudget csharp height initial.length width exponentBits+potential height initial.length width first.state := hn.2.2
  rw [seed_potential] at cn
  change first.cost+next.cost+4+potential height initial.length width next.state ≤ _
  unfold budget
  omega

theorem execute_correct (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)]
    (initial cubic storedX storedF : List Int) (initialValid : Canonical p initial)
    (root : Option (List Int)) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute csharp p field initial cubic storedX storedF root state).state := by
  exact image_correct csharp p field initial cubic storedX storedF initialValid root _
    (seed_correct csharp p initial cubic storedX root state correct)

variable {K : Type*} [Field K]

theorem seed_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x y : K) (initial cubic storedX : List Int)
    (initialValid : Canonical p initial) (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (xMeaning : csharp=false → SchoofPairPowerMeaning.polyAt p hom x storedX=x)
    (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (state : State) (correct : Correct p initial cubic state) :
    SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y
      (seed csharp p initial storedX root state).value=⟨x,y,1⟩ := by
  let first := SchoofFrobeniusWork.xRead csharp p initial storedX state
  let second := SEAElkiesOrdinateRead.execute csharp p initial root first.state
  have hx := SchoofFrobeniusWork.x_read_correct csharp p initial cubic storedX state correct
  have xAt : SchoofPairPowerMeaning.polyAt p hom x first.value=x := by
    cases host : csharp with
    | false => simpa only [first,SchoofFrobeniusWork.xRead,host,Bool.false_eq_true,↓reduceIte] using xMeaning host
    | true =>
        dsimp only [first]
        rw [host]
        rw [SchoofFrobeniusWork.x_read_manual true p initial cubic storedX initialValid
          (by intro impossible; cases impossible) state correct,
          SEAElkiesImageMeaning.reduced_x_at p hom x initial initialValid modulusRoot]
  have yAt : SchoofPairPowerMeaning.evaluatePair p hom x y second.value=y :=
    SEAElkiesOrdinateRead.execute_at csharp p hom x y initial cubic initialValid modulusRoot
      root ready rootMeaning first.state hx
  change SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y
    ⟨(first.value,[]),second.value,SchoofPairPowerWork.one⟩=_
  apply SchoofProjective.Point.ext <;>
    simp only [SchoofFrobeniusWorkMeaning.evaluatePoint,SchoofFrobeniusWorkMeaning.constant_at,
      xAt,yAt,SchoofPairPowerMeaning.one_at]

theorem image_at (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x y : K) (initial cubic storedX storedF : List Int)
    (initialValid : Canonical p initial) (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (xMeaning : csharp=false → SchoofPairPowerMeaning.polyAt p hom x storedX=x)
    (fMeaning : csharp=false → SchoofPairPowerMeaning.polyAt p hom x storedF=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (odd : field%2=1) (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (state : State) (correct : Correct p initial cubic state) :
    SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y
      (image csharp p field initial cubic storedX storedF root state).value=⟨x^field,y^field,1⟩ := by
  cases csharp
  · exact SEAElkiesImageMeaning.python_at p field hom x y initial cubic storedX storedF initialValid
      modulusRoot (xMeaning rfl) (fMeaning rfl) root (fun values found => ready values found rfl)
      rootMeaning odd curve state correct
  · exact SEAElkiesImageMeaning.csharp_at p field hom x y initial cubic initialValid
      modulusRoot root rootMeaning curve state correct

theorem execute_at (csharp : Bool) (p field : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (x y : K) (initial cubic storedX storedF : List Int)
    (initialValid : Canonical p initial) (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (xMeaning : csharp=false → SchoofPairPowerMeaning.polyAt p hom x storedX=x)
    (fMeaning : csharp=false → SchoofPairPowerMeaning.polyAt p hom x storedF=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (odd : field%2=1) (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic)
    (state : State) (correct : Correct p initial cubic state) :
    let result := execute csharp p field initial cubic storedX storedF root state
    SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y result.value.1=⟨x,y,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y result.value.2=⟨x^field,y^field,1⟩ := by
  exact ⟨seed_at csharp p hom x y initial cubic storedX initialValid modulusRoot xMeaning root ready rootMeaning state correct,
    image_at csharp p field hom x y initial cubic storedX storedF initialValid modulusRoot xMeaning fMeaning
      root ready rootMeaning odd curve _ (seed_correct csharp p initial cubic storedX root state correct)⟩

end Cryptopals.SEAElkiesSeedImageWork
