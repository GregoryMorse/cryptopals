import SEAElkiesConstructorProvenance

set_option autoImplicit false
set_option Elab.async false

/-! Meaning of the actual retained seed/image read at a compatible point.
The constructor proves cubic presence, Generated proves its correctness
and x/root representation laws, and compatibility supplies the sign.
No component or Frobenius image is constructed a second time. -/
namespace Cryptopals.SEAElkiesRetainedImageMeaning

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain
open SchoofPreparedRootTransport SchoofFixedCanonicalArrays SchoofPairPowerMeaning
open SEAElkiesConstructorProvenance

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K]

theorem field_odd (child : Child p height width) (good : Good child) : p%2=1 := by
  have distinct : p≠2 := by
    intro equal
    have divides : p ∣ 2 := by rw [equal]
    exact good.two ((ZMod.natCast_eq_zero_iff 2 p).mpr divides)
  exact (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left distinct

theorem root_at (hom : ZMod p →+* K) (x y : K) (child : Child p height width)
    (point : (component child.context child.prepared.root).compatibleOver hom (denote p child.context.cubic) x y)
    (raw : List Int) (stored : child.prepared.root=some raw) : polyAt p hom x raw=y := by
  have selected := point.2.2
  simp only [SchoofPreparedRootTransport.component,stored,Option.map_some] at selected
  unfold polyAt
  exact selected

theorem x_at (hom : ZMod p →+* K) (x : K) (child : Child p height width) (good : Good child)
    (root : (denote p (child.context.initial++[1])).eval₂ hom x=0) (python : child.context.csharp=false) :
    polyAt p hom x child.prepared.x=x := by
  rw [good.built.1.xCorrect python]
  exact SEAElkiesImageMeaning.reduced_x_at p hom x child.context.initial child.context.initialValid root

theorem cubic_at (hom : ZMod p →+* K) (x : K) (child : Child p height width) (good : Good child)
    (ready : Ready child) (root : (denote p (child.context.initial++[1])).eval₂ hom x=0)
    (python : child.context.csharp=false) :
    polyAt p hom x (SEAElkiesPreparedImageWork.cachedCubic child.prepared.state)=polyAt p hom x child.context.cubic :=
  SEAElkiesPreparedImageWork.cached_cubic_at p hom x child.context.initial child.context.cubic root child.prepared.state
    (ready python) good.built.1.valid.2.1

theorem frame_at (hom : ZMod p →+* K) (x y : K) (child : Child p height width) (good : Good child)
    (ready : Ready child)
    (point : (component child.context child.prepared.root).compatibleOver hom (denote p child.context.cubic) x y) :
    let actual := SEAElkiesRetainedImageWork.execute child.context child.prepared ⟨child.prepared.state,[]⟩
    SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y actual.value.1=⟨x,y,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y actual.value.2=⟨x^p,y^p,1⟩ := by
  have root : (denote p (child.context.initial++[1])).eval₂ hom x=0 := point.1
  have curve : y*y=polyAt p hom x child.context.cubic := by simpa only [pow_two,polyAt] using point.2.1
  exact SEAElkiesSeedImageWork.execute_at child.context.csharp p p hom x y child.context.initial child.context.cubic
    child.prepared.x (SEAElkiesPreparedImageWork.cachedCubic child.prepared.state) child.context.initialValid root
    (x_at hom x child good root) (cubic_at hom x child good ready root) child.prepared.root
    good.built.1.rootReady (root_at hom x y child point) (field_odd child good) curve child.prepared.state good.built.1.valid.2.1

end Cryptopals.SEAElkiesRetainedImageMeaning
