import CurveGlobalStateInputBounds

set_option autoImplicit false
set_option Elab.async false

/-! Apply complete per-call prices to the actual generated global leaf
sums. Fresh exact refinement remains conditional on verification policy;
the selected-count bound, not an observed run length, bounds both sums. -/
namespace Cryptopals.CurveGlobalLeafInputPrices

def refinementPrice (verified : Bool) (p : Nat) (a b : Int) (level : Nat) : Nat :=
  if verified then 0 else CurveClassicalRetryInputPrices.residuePrice (SEAObservationCurveEntry.height p a b) level

noncomputable def seaPrice (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (verification : Nat) : Nat :=
  CurveAuxiliaryGeneratedBounds.count p*
    (CurveObservationInputPrices.stepPrice host p a b (CurveAuxiliarySharpProduct.bound p) verification+
      refinementPrice verified p a b (CurveAuxiliarySharpProduct.bound p))

variable {p : Nat} [Fact (Nat.Prime p)]

theorem refinement_bound (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (level : Nat) (selected : step.ell ≤ level) :
    CurveAuxiliaryAdministrationPrice.refinementLeaf config step ≤ refinementPrice config.verifyObservations p config.a config.b level := by
  unfold CurveAuxiliaryAdministrationPrice.refinementLeaf refinementPrice
  split
  · exact Nat.le_refl _
  · exact CurveClassicalRetryInputPrices.original_fresh_bound config.csharp p config.a config.b config.accepted step level selected

theorem sea_sum_bound (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp=true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    CurveAuxiliarySeaPrice.leafSum config ≤ seaPrice config.csharp config.verifyObservations p config.a config.b config.verification := by
  have summed := SchoofSubtractionRowWork.sum_map_bound (SEAControllerGeneratedEntry.selected config)
    (fun step => SEAObservationStepWork.budget config step+CurveAuxiliaryAdministrationPrice.refinementLeaf config step)
    (CurveObservationInputPrices.stepPrice config.csharp p config.a config.b (CurveAuxiliarySharpProduct.bound p) config.verification+
      refinementPrice config.verifyObservations p config.a config.b (CurveAuxiliarySharpProduct.bound p))
    (fun step member => Nat.add_le_add (CurveObservationInputPrices.selected_step_bound config step member room)
      (refinement_bound config step _ (CurveAuxiliarySharpGenerated.sea_bound config room step member)))
  exact summed.trans (Nat.mul_le_mul_right _ (CurveAuxiliaryGeneratedBounds.sea_count config room))

def classicalPrice (p height : Nat) : Nat :=
  CurveAuxiliaryGeneratedBounds.count p*(CurveObservationInputPrices.counterPrice height (CurveAuxiliarySharpProduct.bound p)+3)

theorem classical_sum_bound {height : Nat} (config : SchoofCounterSelectedWork.Configuration p height)
    [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]
    (room : CurveAuxiliaryGeneratedBounds.Room config) :
    CurveAuxiliaryClassicalPrice.residueSum config room ≤ classicalPrice p height := by
  have summed := SchoofSubtractionRowWork.sum_map_bound (CurveAuxiliaryGeneratedBounds.classicalSteps config room)
    (fun step => SchoofCounterResidueWork.budget config.curve step+3)
    (CurveObservationInputPrices.counterPrice height (CurveAuxiliarySharpProduct.bound p)+3)
    (fun step member => Nat.add_le_add_right (CurveObservationInputPrices.counter_bound config.curve step height _
      (Nat.le_refl _) (CurveAuxiliarySharpGenerated.classical_steps config room step member)) 3)
  exact summed.trans (Nat.mul_le_mul_right _ (CurveAuxiliaryGeneratedBounds.classical_count config room))

theorem verified_price (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (verification : Nat) :
    seaPrice host true p a b verification = CurveAuxiliaryGeneratedBounds.count p*
      CurveObservationInputPrices.stepPrice host p a b (CurveAuxiliarySharpProduct.bound p) verification := by
  simp only [seaPrice, refinementPrice, ite_true, Nat.add_zero]

theorem unverified_price (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (verification : Nat) :
    seaPrice host false p a b verification = CurveAuxiliaryGeneratedBounds.count p*
      (CurveObservationInputPrices.stepPrice host p a b (CurveAuxiliarySharpProduct.bound p) verification+
        CurveClassicalRetryInputPrices.residuePrice (SEAObservationCurveEntry.height p a b) (CurveAuxiliarySharpProduct.bound p)) := by
  simp only [seaPrice, refinementPrice, Bool.false_eq_true, ite_false]

end Cryptopals.CurveGlobalLeafInputPrices
