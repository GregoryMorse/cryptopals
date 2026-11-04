import SEAElkiesKernelPointWork
import SEAElkiesHornerCoefficients
import SchoofPairPrimitiveMeaning

set_option autoImplicit false

/-! Rootwise meaning of the entire executed homogeneous program.
The base quotient root and the current point's affine abscissa are
distinct variables. Root extraction explicitly needs a nonzero Z. -/
namespace Cryptopals.SEAElkiesKernelPointMeaning

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofCubicCacheWork SchoofPointRuntime SchoofPairPowerMeaning
open SEAElkiesKernelRowWork SEAElkiesHomogeneousHorner

variable {p height width : Nat} [Fact (Nat.Prime p)] {K : Type*} [Field K]

noncomputable def mapAcc (hom : ZMod p →+* K) (x y : K) (acc : Acc) : K × K :=
  (evaluatePair p hom x y acc.1,evaluatePair p hom x y acc.2)

theorem manual_add_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (left right : Value) :
    evaluatePair p hom x y (SchoofPairLinearWork.manualAdd p ctx.initial left right)=
      evaluatePair p hom x y left+evaluatePair p hom x y right := by
  unfold SchoofPairLinearWork.manualAdd evaluatePair
  simp only [SchoofPairPowerMeaning.sum_at p hom x ctx.initial ctx.initialValid root]
  ring

theorem row_manual_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (X Z2 : Value) (acc : Acc) (coefficient : Int) :
    mapAcc hom x y (SEAElkiesKernelRowWork.manual ctx X Z2 acc coefficient)=
      projectiveStep (evaluatePair p hom x y X) (evaluatePair p hom x y Z2)
        (mapAcc hom x y acc) (coefficient:K) := by
  unfold mapAcc SEAElkiesKernelRowWork.manual projectiveStep
  simp only [manual_add_at ctx hom x y root,
    SchoofPairPowerMeaning.manual_at p hom x y ctx.initial ctx.cubic ctx.initialValid root curve,
    SchoofPairPrimitiveMeaning.constant_at]
  apply Prod.ext
  · rfl
  · dsimp only
    ring

theorem loop_manual_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (X Z2 : Value) (coefficients : List Int) (acc : Acc) :
    mapAcc hom x y (SEAElkiesKernelLoopWork.manual ctx X Z2 coefficients acc)=
      (coefficients.map (fun coefficient : Int => (coefficient:K))).foldl
        (projectiveStep (evaluatePair p hom x y X) (evaluatePair p hom x y Z2)) (mapAcc hom x y acc) := by
  induction coefficients generalizing acc with
  | nil => rfl
  | cons coefficient rest ih =>
      change mapAcc hom x y (SEAElkiesKernelLoopWork.manual ctx X Z2 rest
        (SEAElkiesKernelRowWork.manual ctx X Z2 acc coefficient))=_
      rw [ih,row_manual_at ctx hom x y root curve X Z2 acc coefficient]
      rfl

theorem execute_at (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (low : List Int) (leading : Int) (point : SEAElkiesKernelPointWork.Point)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    evaluatePair p hom x y (SEAElkiesKernelPointWork.execute ctx low leading point state).value=
      (projectiveHorner (evaluatePair p hom x y point.x) ((evaluatePair p hom x y point.z)^2)
        (leading:K) (low.reverse.map (fun coefficient : Int => (coefficient:K)))).2 := by
  rw [SEAElkiesKernelPointWork.erases ctx low leading point state correct]
  let square := SchoofPairProductWork.manual p ctx.initial ctx.cubic point.z point.z
  let initial := SchoofPairProductWork.manual p ctx.initial ctx.cubic SchoofPairPowerWork.one
    (SchoofPairScaleWork.constant p leading)
  have value := congrArg Prod.snd (loop_manual_at ctx hom x y root curve point.x square low.reverse
    (SchoofPairPowerWork.one,initial))
  have squareAt : evaluatePair p hom x y square=(evaluatePair p hom x y point.z)^2 := by
    rw [SchoofPairPowerMeaning.manual_at p hom x y ctx.initial ctx.cubic ctx.initialValid root curve]
    exact (pow_two _).symm
  have initialAt : evaluatePair p hom x y initial=(leading:K) := by
    rw [SchoofPairPowerMeaning.manual_at p hom x y ctx.initial ctx.cubic ctx.initialValid root curve,
      one_at,SchoofPairPrimitiveMeaning.constant_at,_root_.one_mul]
  simp only [mapAcc,squareAt,initialAt,one_at] at value
  exact value

theorem affine_value (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (low : List Int) (leading : Int) (point : SEAElkiesKernelPointWork.Point) (u : K)
    (coordinate : evaluatePair p hom x y point.x=u*(evaluatePair p hom x y point.z)^2)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    evaluatePair p hom x y (SEAElkiesKernelPointWork.execute ctx low leading point state).value=
      ((evaluatePair p hom x y point.z)^2)^low.length*(denote p (low++[leading])).eval₂ hom u := by
  rw [execute_at ctx hom x y root curve low leading point state correct]
  exact SEAElkiesHornerCoefficients.projective_value p hom _ _ u low leading coordinate

theorem zero_iff_root (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (low : List Int) (leading : Int) (point : SEAElkiesKernelPointWork.Point) (u : K)
    (coordinate : evaluatePair p hom x y point.x=u*(evaluatePair p hom x y point.z)^2)
    (nonzero : evaluatePair p hom x y point.z≠0)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    evaluatePair p hom x y (SEAElkiesKernelPointWork.execute ctx low leading point state).value=0 ↔
      (denote p (low++[leading])).eval₂ hom u=0 := by
  rw [execute_at ctx hom x y root curve low leading point state correct]
  exact SEAElkiesHornerCoefficients.zero_iff_root p hom _ _ u low leading coordinate (pow_ne_zero _ nonzero)

theorem zero_denominator (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (low : List Int) (leading : Int) (point : SEAElkiesKernelPointWork.Point)
    (zero : evaluatePair p hom x y point.z=0)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    evaluatePair p hom x y (SEAElkiesKernelPointWork.execute ctx low leading point state).value=
      (leading:K)*(evaluatePair p hom x y point.x)^low.length := by
  rw [execute_at ctx hom x y root curve low leading point state correct,zero]
  simp only [zero_pow (by decide : (2:Nat)≠0),SEAElkiesHornerCoefficients.zero_denominator_value,
    List.length_map,List.length_reverse]

theorem literal_zero_implies_root (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (low : List Int) (leading : Int) (point : SEAElkiesKernelPointWork.Point) (u : K)
    (coordinate : evaluatePair p hom x y point.x=u*(evaluatePair p hom x y point.z)^2)
    (nonzero : evaluatePair p hom x y point.z≠0)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state)
    (zero : (SEAElkiesKernelPointWork.execute ctx low leading point state).value=([],[])) :
    (denote p (low++[leading])).eval₂ hom u=0 := by
  apply (zero_iff_root ctx hom x y root curve low leading point u coordinate nonzero state correct).mp
  rw [zero]
  simp [evaluatePair,polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_empty]

end Cryptopals.SEAElkiesKernelPointMeaning
