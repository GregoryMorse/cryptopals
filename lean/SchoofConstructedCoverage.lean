import SchoofConstructedProperReport

set_option autoImplicit false

/-! Geometric coverage of the literal computed children, including their
normalization and eager/lazy stored-root representation. Coverage is over
arbitrary extension fields; prime-field root enumeration is not used. -/
namespace Cryptopals.SchoofConstructedCoverage

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SchoofPointRuntime
open SchoofPreparedRootTransport SchoofFactorChildConstruction SchoofWholeNormSplitWork
open SchoofSplitTermination

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K]

theorem root_meaning (ctx : Context p height width) (root : Option (List Int)) (hom : ZMod p →+* K) (x y : K)
    (point : (component ctx root).compatibleOver hom (denote p ctx.cubic) x y)
    (raw : List Int) (found : root=some raw) : (denote p raw).eval₂ hom x=y := by
  simpa only [component,RuntimeComponent.compatibleOver,found,Option.map_some] using point.2.2

theorem normalized_root (ctx : Context p height width) (raw : Input p height width) (hom : ZMod p →+* K) (x : K)
    (zero : (denote p raw.values).eval₂ hom x=0) :
    (denote p ((childContext ctx raw).initial++[1])).eval₂ hom x=0 := by
  rw [normalized_polynomial,eval₂_mul,zero,zero_mul]

theorem build_compatible (ctx : Context p height width) (raw : Input p height width) (a : Int)
    (root : Option (List Int)) (hom : ZMod p →+* K) (x y : K)
    (zero : (denote p raw.values).eval₂ hom x=0) (curve : y^2=(denote p ctx.cubic).eval₂ hom x)
    (meaning : ∀ stored, root=some stored → (denote p stored).eval₂ hom x=y) :
    (component (build ctx raw a root).context (build ctx raw a root).prepared.root).compatibleOver hom (denote p ctx.cubic) x y := by
  apply (prepared_compatible (childContext ctx raw) a root hom x y).mpr
  refine ⟨normalized_root ctx raw hom x zero,curve,?_⟩
  cases selected : root with
  | none => trivial
  | some stored => exact meaning stored selected

theorem factor_cover (ctx : Context p height width) (input : List Int)
    (nonunit : SchoofComputedFactor.factor ctx input≠[1])
    (proper : SchoofComputedFactor.factor ctx input≠ctx.initial++[1]) (a : Int) (root : Option (List Int))
    (hom : ZMod p →+* K) (x y : K)
    (point : (component ctx root).compatibleOver hom (denote p ctx.cubic) x y) :
    (component (build ctx (left ctx input nonunit proper) a root).context (build ctx (left ctx input nonunit proper) a root).prepared.root).compatibleOver hom (denote p ctx.cubic) x y ∨
      (component (build ctx (right ctx input nonunit proper) a root).context (build ctx (right ctx input nonunit proper) a root).prepared.root).compatibleOver hom (denote p ctx.cubic) x y := by
  have product := congrArg (denote p) (SchoofComputedFactor.checks ctx input nonunit proper).2.2.1
  rw [show denote p (multiplyIntegerLoops p (SchoofComputedFactor.factor ctx input) (SchoofComputedFactor.quotient ctx input))=
    denote p (SchoofComputedFactor.factor ctx input)*denote p (SchoofComputedFactor.quotient ctx input) from multiplyIntegerLoops_correct p _ _] at product
  have evaluated := congrArg (fun value : Polynomial (ZMod p) => value.eval₂ hom x) product
  have parentZero : (denote p (ctx.initial++[1])).eval₂ hom x=0 := point.1
  rw [eval₂_mul,parentZero] at evaluated
  rcases mul_eq_zero.mp evaluated with leftZero|rightZero
  · exact Or.inl (build_compatible ctx _ a root hom x y leftZero point.2.1 (root_meaning ctx root hom x y point))
  · exact Or.inr (build_compatible ctx _ a root hom x y rightZero point.2.1 (root_meaning ctx root hom x y point))

theorem proper_report_cover (ctx : Context p height width) (value : SchoofPairProductWork.Value) (state : Runtime)
    (domain : SchoofConstructedProperReport.Domain ctx value state) (a : Int) (root : Option (List Int))
    (hom : ZMod p →+* K) (x y : K)
    (point : (component ctx root).compatibleOver hom (denote p ctx.cubic) x y) :
    let report := SchoofConstructedProperReport.execute ctx value state domain a root
    (component report.left.context report.left.prepared.root).compatibleOver hom (denote p ctx.cubic) x y ∨
      (component report.right.context report.right.prepared.root).compatibleOver hom (denote p ctx.cubic) x y :=
  factor_cover ctx (SchoofProperSplitWork.norm ctx value) _ _ a root hom x y point

theorem curve_root_cover (ctx : Context p height width) (leftRoot rightRoot : List Int)
    (law : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic leftRoot)
    (opposite : denote p rightRoot= -denote p leftRoot) (hom : ZMod p →+* K) (x y : K)
    (zero : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y^2=(denote p ctx.cubic).eval₂ hom x) :
    (denote p leftRoot).eval₂ hom x=y ∨ (denote p rightRoot).eval₂ hom x=y := by
  have evaluated := congrArg (fun value : Polynomial (ZMod p) => value.eval₂ hom x) law
  rw [SchoofComponentSplit.eval₂_remainder_at_root hom _ _ x zero,
    SchoofComponentSplit.eval₂_remainder_at_root hom _ _ x zero,eval₂_pow] at evaluated
  have product : (y-(denote p leftRoot).eval₂ hom x)*(y+(denote p leftRoot).eval₂ hom x)=0 := by
    calc
      _ = y^2-((denote p leftRoot).eval₂ hom x)^2 := by ring
      _ = 0 := by rw [curve,evaluated,sub_self]
  rcases mul_eq_zero.mp product with same|negative
  · exact Or.inl (sub_eq_zero.mp same).symm
  · right
    rw [opposite,eval₂_neg]
    exact (eq_neg_of_add_eq_zero_left negative).symm

theorem validation_opposite (ctx : Context p height width) (value : SchoofPairProductWork.Value)
    (reduced : SchoofReducedTraceOperands.ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    denote p (SchoofSignRootValidation.execute ctx value reduced unit state).opposite=
      -denote p (SchoofSignRootValidation.execute ctx value reduced unit state).root := by
  rw [(SchoofSignRootValidation.fields ctx value reduced unit state).1,
    (SchoofSignRootValidation.fields ctx value reduced unit state).2,
    SchoofSelectedRootWork.root_exact ctx value reduced unit state valid,
    SchoofSelectedRootWork.opposite_exact ctx value reduced unit state valid]
  exact SchoofSelectedRootArrays.opposite_meaning ctx value reduced unit

theorem sign_cover (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (reduced : SchoofReducedTraceOperands.ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state)
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) (a : Int)
    (hom : ZMod p →+* K) (x y : K) (point : (component ctx none).compatibleOver hom (denote p ctx.cubic) x y) :
    let raw := SchoofSignChildConstruction.modulusInput ctx room
    let report := SchoofSignRootValidation.execute ctx value reduced unit state
    (component (build ctx raw a (some report.root)).context (build ctx raw a (some report.root)).prepared.root).compatibleOver hom (denote p ctx.cubic) x y ∨
      (component (build ctx raw a (some report.opposite)).context (build ctx raw a (some report.opposite)).prepared.root).compatibleOver hom (denote p ctx.cubic) x y := by
  let report := SchoofSignRootValidation.execute ctx value reduced unit state
  have laws := SchoofSignChildConstruction.root_laws ctx value reduced unit state valid empty
  have cover := curve_root_cover ctx report.root report.opposite laws.1 (validation_opposite ctx value reduced unit state valid) hom x y point.1 point.2.1
  rcases cover with selected|opposite
  · exact Or.inl (build_compatible ctx _ a (some report.root) hom x y point.1 point.2.1
      (by intro stored same; cases same; exact selected))
  · exact Or.inr (build_compatible ctx _ a (some report.opposite) hom x y point.1 point.2.1
      (by intro stored same; cases same; exact opposite))

theorem whole_report_cover (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int)
    (hom : ZMod p →+* K) (x y : K) (point : (component ctx none).compatibleOver hom (denote p ctx.cubic) x y) :
    let report := execute ctx room value state domain a
    (component report.left.context report.left.prepared.root).compatibleOver hom (denote p ctx.cubic) x y ∨
      (component report.right.context report.right.prepared.root).compatibleOver hom (denote p ctx.cubic) x y := by
  unfold execute
  dsimp only
  split
  · exact sign_cover ctx room value domain.reduced _ _ (after_valid ctx value state domain) (empty_norm ctx value state domain) a hom x y point
  · exact factor_cover ctx value.2 _ _ a none hom x y point

end Cryptopals.SchoofConstructedCoverage
