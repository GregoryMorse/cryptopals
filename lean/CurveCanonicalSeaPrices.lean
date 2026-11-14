import CurveOriginalSignedInputs

set_option autoImplicit false
set_option Elab.async false

/-! Field-bit SEA specialization. The p-valued coefficient below is a
symbolic size cap in a static price, never an executed curve. Every raw
coefficient-dependent fee is proved bounded before using this shape.
There is no maximization or enumeration over successful executions. -/
namespace Cryptopals.CurveCanonicalSeaPrices

variable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
variable (aa : a.natAbs.size ≤ p.size) (bb : b.natAbs.size ≤ p.size)
include aa bb

omit [Fact (Nat.Prime p)] in
theorem kernel_height :
    SEAElkiesKernelPriceInputs.parameterHeight p a b=SEAElkiesKernelPriceInputs.parameterHeight p p p := by
  unfold SEAElkiesKernelPriceInputs.parameterHeight
  simp only [Int.natAbs_natCast,max_self]
  omega

omit [Fact (Nat.Prime p)] in
theorem entry_height : SEAObservationCurveEntry.height p a b=SEAObservationCurveEntry.height p p p := by
  unfold SEAObservationCurveEntry.height
  simp only [Int.natAbs_natCast,max_self]
  omega

omit [Fact (Nat.Prime p)] in
theorem prelude_bound (level : Nat) :
    SEAElkiesParentPreludeWork.budget p level a b ≤ SEAElkiesParentPreludeWork.budget p level p p ∧
      SEAAtkinParentPreludeWork.budget p level a b ≤ SEAAtkinParentPreludeWork.budget p level p p := by
  have bits : max a.natAbs.size b.natAbs.size ≤ p.size := max_le aa bb
  have curve := CurveCheckedAttemptInputPrices.curve_mono p _ p.size bits
  have raw : SEAElkiesParentJInverseWork.budget p (max a.natAbs.size b.natAbs.size) p.size ≤
      SEAElkiesParentJInverseWork.budget p p.size p.size := by
    unfold SEAElkiesParentJInverseWork.budget SEAElkiesParentJRawWork.budget SEAElkiesParentJRawWork.height SEAFieldScalarWork.normalizeBudget
    gcongr
  unfold SEAElkiesParentPreludeWork.budget SEAAtkinParentPreludeWork.budget
    SEAElkiesParentPreludeWork.parameterBits SEAAtkinParentPreludeWork.parameterBits
  simp only [Int.natAbs_natCast,max_self]
  constructor <;> omega

omit [Fact (Nat.Prime p)] in
theorem proposal_bound (host : Bool) (level verification : Nat) :
    CurveRegularProposalInputPrices.proposalPrice host p level verification a b p.size ≤
      CurveRegularProposalInputPrices.proposalPrice host p level verification p p p.size := by
  have left := CurveKernelScreenInputPrices.normalize_mono p a.natAbs.size p.size aa
  have right := CurveKernelScreenInputPrices.normalize_mono p b.natAbs.size p.size bb
  unfold CurveRegularProposalInputPrices.proposalPrice CurveRegularProposalInputPrices.bodyPrice
    SEARegularScalarInstance.inputBudget
  simp only [Int.natAbs_natCast]
  omega

omit [Fact (Nat.Prime p)] in
theorem regular_bound (host : Bool) (level verification : Nat) :
    CurveCheckedAttemptInputPrices.regularPrice host p a b level verification ≤
      CurveCheckedAttemptInputPrices.regularPrice host p p p level verification := by
  have proposal := proposal_bound p a b aa bb host level verification
  have height := kernel_height p a b aa bb
  unfold CurveCheckedAttemptInputPrices.regularPrice CurveKernelOriginalInputBounds.price CurveVeluInputPrices.price
    CurveCheckedAttemptInputPrices.attemptPrice CurveCheckedAttemptInputPrices.checkedPrice
    CurveMembershipTailInputPrices.tailPrice CurveElkiesRetryInputPrices.initializedPrice
  rw [height]
  omega

theorem root_prefix_bound (host : Bool) (level verification : Nat) :
    CurveRootPrefixInputPrices.rootPrefixPrice host p level verification a b ≤
      CurveRootPrefixInputPrices.rootPrefixPrice host p level verification p p := by
  have before := (prelude_bound p a b aa bb level).1
  unfold CurveRootPrefixInputPrices.rootPrefixPrice CurveRootPrefixInputPrices.fixedPrefixPrice
    CurveRootPrefixInputPrices.relationPrefixPrice
  omega

theorem fast_bound (host : Bool) (level verification : Nat) :
    CurveAtkinParentInputPrices.fastPrice host p a b level verification ≤
      CurveAtkinParentInputPrices.fastPrice host p p p level verification := by
  have root := root_prefix_bound p a b aa bb host level verification
  have regular := regular_bound p a b aa bb host level verification
  have atkin := (prelude_bound p a b aa bb level).2
  unfold CurveAtkinParentInputPrices.fastPrice CurveElkiesParentInputPrices.parentPrice CurveAtkinParentInputPrices.parentPrice
  omega

theorem step_bound (host : Bool) (level verification : Nat) :
    CurveObservationInputPrices.stepPrice host p a b level verification ≤
      CurveObservationInputPrices.stepPrice host p p p level verification := by
  have fast := fast_bound p a b aa bb host level verification
  unfold CurveObservationInputPrices.stepPrice
  rw [entry_height p a b aa bb]
  omega

theorem leaves_bound (host verified : Bool) (verification : Nat) :
    CurveGlobalLeafInputPrices.seaPrice host verified p a b verification ≤
      CurveGlobalLeafInputPrices.seaPrice host verified p p p verification := by
  have step := step_bound p a b aa bb host (CurveAuxiliarySharpProduct.bound p) verification
  unfold CurveGlobalLeafInputPrices.seaPrice CurveGlobalLeafInputPrices.refinementPrice
  rw [entry_height p a b aa bb]
  gcongr

omit [Fact (Nat.Prime p)] in
theorem rhs_bound (host : Bool) : SEAPointRhsWork.budget host p a b ≤ SEAPointRhsWork.budget host p p p := by
  have input : SEAPointRhsWork.inputBits p a b ≤ SEAPointRhsWork.inputBits p p p := by
    unfold SEAPointRhsWork.inputBits
    simp only [Int.natAbs_natCast]
    omega
  have arithmetic : SEAPointRhsWork.arithmeticBudget (SEAPointRhsWork.inputBits p a b) ≤
      SEAPointRhsWork.arithmeticBudget (SEAPointRhsWork.inputBits p p p) := by
    unfold SEAPointRhsWork.arithmeticBudget
    gcongr
  have normalized := CurveKernelScreenInputPrices.normalize_mono p (SEAPointRhsWork.rawBits p a b)
    (SEAPointRhsWork.rawBits p p p) (by unfold SEAPointRhsWork.rawBits; omega)
  unfold SEAPointRhsWork.budget SEAModularRootEntryWork.budget
  omega

omit [Fact (Nat.Prime p)] in
theorem point_preparation_bound (host : Bool) (limit : Nat) :
    SEAPointPreparationEntry.budget host p a b limit ≤ SEAPointPreparationEntry.budget host p p p limit := by
  have left := CurveKernelScreenInputPrices.normalize_mono p a.natAbs.size p.size aa
  have right := CurveKernelScreenInputPrices.normalize_mono p b.natAbs.size p.size bb
  have rhs := rhs_bound p a b aa bb host
  have rows : SEAPointScanWork.budget host p a b limit ≤ SEAPointScanWork.budget host p p p limit := by
    unfold SEAPointScanWork.budget SEAPointScanWork.rowBudget
    gcongr
  unfold SEAPointPreparationEntry.budget SEAGroupEntryWork.budget
  simp only [Int.natAbs_natCast]
  omega

theorem controller_bound (host verified : Bool) (limit verification : Nat) :
    CurveGlobalControllerInputPrices.controllerPrice host verified p a b limit verification ≤
      CurveGlobalControllerInputPrices.controllerPrice host verified p p p limit verification := by
  have points := point_preparation_bound p a b aa bb host limit
  have leaves := leaves_bound p a b aa bb host verified verification
  unfold CurveGlobalControllerInputPrices.controllerPrice
  omega

theorem original_bound (host verified : Bool) (raw : Option Int) (verification rounds cap : Nat) :
    CurveOriginalFinitePrices.seaPrice host verified p a b raw verification rounds cap ≤
      CurveOriginalFinitePrices.seaPrice host verified p p p raw verification rounds cap := by
  have controller := controller_bound p a b aa bb host verified (SEAControllerOriginalEntry.limit (p := p) raw) verification
  unfold CurveOriginalFinitePrices.seaPrice SEAObservationEntryWork.budget SEAObservationCurveEntry.budget
  rw [entry_height p a b aa bb]
  omega

omit aa bb in
noncomputable def price (host verified : Bool) (raw : Option Int) (verification rounds cap : Nat) : Nat :=
  CurveOriginalFinitePrices.seaPrice host verified p p p raw verification rounds cap

omit aa bb in
theorem complete_cost (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (ac : 0 ≤ input.a ∧ input.a < p) (bc : 0 ≤ input.b ∧ input.b < p) :
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work+
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤
      price p input.csharp input.verifyObservations raw input.verification rounds cap :=
  (CurveOriginalFinitePrices.sea_complete_cost input raw rounds cap tables wordWidth supported).trans
    (original_bound p input.a input.b (CurveOriginalSignedInputs.canonical_bits p input.a ac)
      (CurveOriginalSignedInputs.canonical_bits p input.b bc) input.csharp input.verifyObservations raw input.verification rounds cap)

omit aa bb in
theorem order_with_price (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=true)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (ac : 0 ≤ input.a ∧ input.a < p) (bc : 0 ≤ input.b ∧ input.b < p) :
    (∃ value, (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result=.ok value ∧
      value.1=(Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)) ∧
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work+
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤
      price p input.csharp input.verifyObservations raw input.verification rounds cap :=
  ⟨SEAOriginalGeneratedEntry.accepted_completes input raw rounds cap tables accepted supported,
    complete_cost p input raw rounds cap tables wordWidth supported ac bc⟩

end Cryptopals.CurveCanonicalSeaPrices
