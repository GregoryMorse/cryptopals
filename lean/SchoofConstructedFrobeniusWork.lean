import SchoofSignedFrobeniusEntryWork

set_option autoImplicit false

/-! Complete one-time construction, generated prepared invariants and
signed Frobenius entry. Optional root validity is a polynomial equation,
not an assumed successful initialization or accepted transcript. -/
namespace Cryptopals.SchoofConstructedFrobeniusWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork

def RootLaw (p : Nat) [Fact (Nat.Prime p)] (initial cubic raw : List Int) : Prop :=
  (denote p raw)^2 %ₘ denote p (initial++[1])=denote p cubic %ₘ denote p (initial++[1])

theorem root_guard_iff (p : Nat) [Fact (Nat.Prime p)] (initial cubic raw : List Int) (initialValid : Canonical p initial) :
    SchoofModularProductWork.manual p initial (SchoofCubicCacheWork.manual p initial raw) (SchoofCubicCacheWork.manual p initial raw)=
      SchoofCubicCacheWork.manual p initial cubic ↔ RootLaw p initial cubic raw := by
  let reduced := SchoofCubicCacheWork.manual p initial raw
  have rawMeaning := SchoofReductionDispatchWork.schoolbook_correct true p initial raw initialValid
  have cubicMeaning := SchoofReductionDispatchWork.schoolbook_correct true p initial cubic initialValid
  have product := SchoofReductionDispatchWork.schoolbook_correct true p initial (multiplyIntegerLoops p reduced reduced) initialValid
  have multiplyMeaning : denote p (multiplyIntegerLoops p reduced reduced)=denote p reduced*denote p reduced :=
    multiplyIntegerLoops_correct p reduced reduced
  rw [multiplyMeaning] at product
  change denote p reduced=denote p raw %ₘ denote p (initial++[1]) at rawMeaning
  rw [rawMeaning,← Polynomial.mul_modByMonic] at product
  have productMeaning : denote p (SchoofModularProductWork.manual p initial reduced reduced)=
      (denote p raw)^2 %ₘ denote p (initial++[1]) := by simpa only [SchoofModularProductWork.manual,pow_two] using product
  change denote p (SchoofCubicCacheWork.manual p initial cubic)=denote p cubic %ₘ denote p (initial++[1]) at cubicMeaning
  constructor
  · intro same
    have actual := congrArg (denote p) same
    change denote p (SchoofModularProductWork.manual p initial reduced reduced)=denote p (SchoofCubicCacheWork.manual p initial cubic) at actual
    simpa only [RootLaw,productMeaning,cubicMeaning] using actual
  · intro law
    have actual := normalizeFieldArray_eq_of_polynomial_eq p _ _ ((productMeaning.trans law).trans cubicMeaning.symm)
    dsimp only [reduced] at actual
    simpa only [SchoofModularProductWork.manual,SchoofCubicCacheWork.manual,
      SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos] using actual

theorem python_acceptance_iff (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (a : Int) (root : Option (List Int)) :
    (SchoofPreparedInitializationWork.eager p initial cubic a root).accepted=true ↔
      ∀ raw, root=some raw → RootLaw p initial cubic raw := by
  rw [SchoofPreparedInitializationWork.eager_acceptance_iff p initial cubic initialValid a root]
  constructor
  · intro all raw found
    exact (root_guard_iff p initial cubic raw initialValid).mp (all raw found)
  · intro all raw found
    exact (root_guard_iff p initial cubic raw initialValid).mpr (all raw found)

theorem initialization_acceptance_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (a : Int) (root : Option (List Int)) :
    (SchoofPreparedInitializationWork.execute csharp p initial cubic a root).accepted=true ↔
      csharp=true ∨ ∀ raw, root=some raw → RootLaw p initial cubic raw := by
  cases csharp
  · simpa only [SchoofPreparedInitializationWork.execute,Bool.false_eq_true,↓reduceIte,false_or] using
      python_acceptance_iff p initial cubic initialValid a root
  · simp only [SchoofPreparedInitializationWork.execute,↓reduceIte,true_or]

theorem eager_cubic_ready (p : Nat) (initial cubic : List Int) (a : Int) (root : Option (List Int)) :
    (SchoofPreparedInitializationWork.eager p initial cubic a root).state.cubic.isSome=true := by
  cases root <;>
    change (load false p initial cubic (reduce false p initial [0,1] SchoofPreparedInitializationWork.fresh).state).state.cubic.isSome=true
  all_goals rw [load_ready]; rfl

theorem initialization_potential (csharp : Bool) (p height degree width : Nat) (initial cubic : List Int)
    (a : Int) (root : Option (List Int)) :
    potential height degree width (SchoofPreparedInitializationWork.execute csharp p initial cubic a root).state=
      if csharp then missBudget height degree width else 0 := by
  cases csharp
  · change (if (SchoofPreparedInitializationWork.eager p initial cubic a root).state.cubic.isSome then 0 else _)=0
    rw [eager_cubic_ready]
    rfl
  · rfl

def initializeAndCall (csharp : Bool) (p : Nat) (field : Int) (initial cubic : List Int) (a : Int) (root : Option (List Int)) :
    SchoofSignedFrobeniusEntryWork.Report :=
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  if prepared.accepted then
    let actual := SchoofSignedFrobeniusEntryWork.execute csharp p field initial cubic prepared.x prepared.root prepared.state
    ⟨actual.value,actual.state,prepared.cost+actual.cost⟩
  else ⟨none,prepared.state,prepared.cost⟩

def initializedBudget (csharp : Bool) (height degree width exponentBits : Nat) : Nat :=
  SchoofPreparedInitializationWork.budget csharp height degree width+
    SchoofSignedFrobeniusEntryWork.budget height degree width exponentBits+
      (if csharp then missBudget height degree width else 0)

theorem initialized_cost (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (field : Int) (fieldBound : field.natAbs.size ≤ exponentBits) (initial cubic : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width) (cubicBound : Bounded height width cubic)
    (a : Int) (aBound : a.natAbs.size ≤ height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    (initializeAndCall csharp p field initial cubic a root).cost+
        potential height initial.length width (initializeAndCall csharp p field initial cubic a root).state ≤
      initializedBudget csharp height initial.length width exponentBits := by
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  have built := SchoofPreparedInitializationWork.execute_closed csharp p height width oneLt within initial cubic initialValid degreeBound wide cubicBound a aBound root rootBound
  have initCost : prepared.cost ≤ SchoofPreparedInitializationWork.budget csharp height initial.length width := built.2.2.2.2
  have initialPotential := initialization_potential csharp p height initial.length width initial cubic a root
  have call := SchoofSignedFrobeniusEntryWork.cost_potential csharp p height width exponentBits oneLt within field fieldBound
    initial cubic prepared.x initialValid degreeBound wide cubicBound built.1 prepared.root built.2.2.1 prepared.state built.2.2.2.1
  change potential height initial.length width prepared.state=_ at initialPotential
  change ((if prepared.accepted then _ else _) : SchoofSignedFrobeniusEntryWork.Report).cost+potential height initial.length width ((if prepared.accepted then _ else _) : SchoofSignedFrobeniusEntryWork.Report).state ≤ _
  by_cases accepted : prepared.accepted=true
  · rw [ite_eq_left accepted]
    change prepared.cost+(SchoofSignedFrobeniusEntryWork.execute csharp p field initial cubic prepared.x prepared.root prepared.state).cost+
      potential height initial.length width (SchoofSignedFrobeniusEntryWork.execute csharp p field initial cubic prepared.x prepared.root prepared.state).state ≤ _
    rw [initialPotential] at call
    unfold initializedBudget
    omega
  · rw [ite_eq_right accepted,initialPotential]
    change prepared.cost+(if csharp then missBudget height initial.length width else 0) ≤ _
    unfold initializedBudget
    omega

theorem initialized_acceptance_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int) (initial cubic : List Int)
    (initialValid : Canonical p initial) (a : Int) (root : Option (List Int)) :
    (initializeAndCall csharp p field initial cubic a root).value.isSome=true ↔
      (csharp=true ∨ ∀ raw, root=some raw → RootLaw p initial cubic raw) ∧ 0 ≤ field ∧ field%2=1 := by
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  have classification := initialization_acceptance_iff csharp p initial cubic initialValid a root
  change prepared.accepted=true ↔ _ at classification
  change ((if prepared.accepted then _ else _) : SchoofSignedFrobeniusEntryWork.Report).value.isSome=true ↔ _
  by_cases accepted : prepared.accepted=true
  · rw [ite_eq_left accepted]
    change (SchoofSignedFrobeniusEntryWork.execute csharp p field initial cubic prepared.x prepared.root prepared.state).value.isSome=true ↔ _
    rw [SchoofSignedFrobeniusEntryWork.accepted_iff]
    exact ⟨fun h => ⟨classification.mp accepted,h⟩,fun h => h.2⟩
  · rw [ite_eq_right accepted]
    constructor
    · intro impossible; cases impossible
    · intro conditions
      exact False.elim (accepted (classification.mpr conditions.1))

theorem prepared_root_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x y : K) (initial cubic : List Int) (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0) (a : Int) (root : Option (List Int))
    (rawMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (values : List Int) (stored : (SchoofPreparedInitializationWork.execute csharp p initial cubic a root).root=some values) :
    SchoofPairPowerMeaning.polyAt p hom x values=y := by
  cases csharp
  · have observed := SchoofPreparedInitializationWork.eager_root_manual p initial cubic initialValid a root
    change (SchoofPreparedInitializationWork.eager p initial cubic a root).root=some values at stored
    rw [observed] at stored
    cases root with
    | none => cases stored
    | some raw =>
        have equal := Option.some.inj stored
        rw [← equal,SchoofPairPowerMeaning.cubic_at p hom x initial raw initialValid modulusRoot]
        exact rawMeaning raw rfl
  · exact rawMeaning values stored

theorem initialized_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int)
    (nonnegative : 0 ≤ field) (odd : field%2=1) {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0) (a : Int) (root : Option (List Int))
    (rootLaw : ∀ raw, root=some raw → RootLaw p initial cubic raw)
    (rawMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic) :
    ∃ images, (initializeAndCall csharp p field initial cubic a root).value=some images ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.1=⟨x^field.toNat,y^field.toNat,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.2=⟨(x^field.toNat)^field.toNat,(y^field.toNat)^field.toNat,1⟩ := by
  let prepared := SchoofPreparedInitializationWork.execute csharp p initial cubic a root
  have accepted : prepared.accepted=true := (initialization_acceptance_iff csharp p initial cubic initialValid a root).mpr (Or.inr rootLaw)
  have actual := SchoofSignedFrobeniusEntryWork.accepted_meaning csharp p field nonnegative odd hom x y initial cubic prepared.x initialValid
    (SchoofPreparedInitializationWork.stored_x_manual csharp p initial cubic initialValid a root)
    modulusRoot prepared.root
    (fun values returned python => SchoofPreparedInitializationWork.stored_root_ready csharp p (Fact.out : Nat.Prime p).pos initial cubic a root python values returned)
    (prepared_root_meaning csharp p hom x y initial cubic initialValid modulusRoot a root rawMeaning)
    curve prepared.state (SchoofPreparedInitializationWork.execute_correct csharp p initial cubic initialValid a root)
  change ∃ images, ((if prepared.accepted then _ else _) : SchoofSignedFrobeniusEntryWork.Report).value=some images ∧ _
  rw [ite_eq_left accepted]
  exact actual

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int)
    (original cubic : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) (a : Int) (root : Option (List Int)) :
    SchoofSignedFrobeniusEntryWork.Report :=
  let low := SchoofModulusConstructionWork.low p original lead nonzero
  let actual := initializeAndCall csharp p field low cubic a root
  ⟨actual.value,actual.state,SchoofModulusConstructionWork.cost csharp p original lead nonzero+actual.cost⟩

def budget (csharp : Bool) (height degree width exponentBits : Nat) : Nat :=
  SchoofModulusConstructionWork.budget csharp height width+initializedBudget csharp height degree width exponentBits

theorem cost_bound (csharp : Bool) (p height width exponentBits : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (field : Int) (fieldBound : field.natAbs.size ≤ exponentBits) (original cubic : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (originalBound : Bounded height width (original++[lead])) (wide : 2 ≤ width) (cubicBound : Bounded height width cubic)
    (a : Int) (aBound : a.natAbs.size ≤ height) (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    (execute csharp p field original cubic lead nonzero a root).cost+
        potential height original.length width (execute csharp p field original cubic lead nonzero a root).state ≤
      budget csharp height original.length width exponentBits := by
  let low := SchoofModulusConstructionWork.low p original lead nonzero
  have normalized := SchoofModulusConstructionWork.cost_bound csharp p height width within original lead nonzero originalBound
  have degree : low.length ≤ width := by
    rw [SchoofModulusConstructionWork.low_length]
    have bound := originalBound.1
    simp only [List.length_append,List.length_singleton] at bound
    omega
  have actual := initialized_cost csharp p height width exponentBits (Fact.out : Nat.Prime p).one_lt within field fieldBound low cubic
    (SchoofModulusConstructionWork.low_canonical p original lead nonzero) degree wide cubicBound a aBound root rootBound
  change (initializeAndCall csharp p field low cubic a root).cost+
    potential height low.length width (initializeAndCall csharp p field low cubic a root).state ≤ _ at actual
  rw [show low.length=original.length from SchoofModulusConstructionWork.low_length p original lead nonzero] at actual
  unfold execute budget
  dsimp only
  change SchoofModulusConstructionWork.cost csharp p original lead nonzero+(initializeAndCall csharp p field low cubic a root).cost+
    potential height original.length width (initializeAndCall csharp p field low cubic a root).state ≤ _
  omega

theorem original_root_transfer (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x : K) (original : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (originalRoot : (denote p (original++[lead])).eval₂ hom x=0) :
    (denote p (SchoofModulusConstructionWork.low p original lead nonzero++[1])).eval₂ hom x=0 := by
  rw [← SchoofModulusConstructionWork.output_encoding csharp p original lead nonzero]
  exact (SchoofModulusConstructionWork.output_root_iff csharp p hom x original lead nonzero).mpr originalRoot


theorem constructed_acceptance_iff (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int)
    (original cubic : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0) (a : Int) (root : Option (List Int)) :
    (execute csharp p field original cubic lead nonzero a root).value.isSome=true ↔
      (csharp=true ∨ ∀ raw, root=some raw → RootLaw p (SchoofModulusConstructionWork.low p original lead nonzero) cubic raw) ∧
        0 ≤ field ∧ field%2=1 :=
  initialized_acceptance_iff csharp p field _ cubic (SchoofModulusConstructionWork.low_canonical p original lead nonzero) a root

theorem constructed_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int)
    (nonnegative : 0 ≤ field) (odd : field%2=1) {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (original cubic : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (originalRoot : (denote p (original++[lead])).eval₂ hom x=0) (a : Int) (root : Option (List Int))
    (rootLaw : ∀ raw, root=some raw → RootLaw p (SchoofModulusConstructionWork.low p original lead nonzero) cubic raw)
    (rawMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic) :
    ∃ images, (execute csharp p field original cubic lead nonzero a root).value=some images ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.1=⟨x^field.toNat,y^field.toNat,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.2=⟨(x^field.toNat)^field.toNat,(y^field.toNat)^field.toNat,1⟩ :=
  initialized_meaning csharp p field nonnegative odd hom x y _ cubic
    (SchoofModulusConstructionWork.low_canonical p original lead nonzero)
    (original_root_transfer csharp p hom x original lead nonzero originalRoot) a root rootLaw rawMeaning curve

theorem cubic_bound (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height) (wide : 4 ≤ width)
    (a b : Int) (aBound : a.natAbs.size ≤ height) (bBound : b.natAbs.size ≤ height) :
    Bounded height width [b,a,0,1] := by
  have oneBound := (SchoofPreparedInitializationWork.literal_bounds p height width oneLt within (by omega) a aBound).1.2 1 (by simp)
  constructor
  · simp only [List.length_cons,List.length_nil]
    omega
  · intro value member
    simp only [List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl|rfl|rfl|rfl
    · exact bBound
    · exact aBound
    · simp
    · exact oneBound

theorem curve_cost_bound (csharp : Bool) (p height width exponentBits : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (field : Int) (fieldBound : field.natAbs.size ≤ exponentBits) (original : List Int) (lead : Int) (nonzero : (lead : ZMod p)≠0)
    (originalBound : Bounded height width (original++[lead])) (wide : 4 ≤ width)
    (a b : Int) (aBound : a.natAbs.size ≤ height) (bBound : b.natAbs.size ≤ height)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    (execute csharp p field original [b,a,0,1] lead nonzero a root).cost+
        potential height original.length width (execute csharp p field original [b,a,0,1] lead nonzero a root).state ≤
      budget csharp height original.length width exponentBits :=
  cost_bound csharp p height width exponentBits within field fieldBound original [b,a,0,1] lead nonzero originalBound (by omega)
    (cubic_bound p height width (Fact.out : Nat.Prime p).one_lt within wide a b aBound bBound) a aBound root rootBound

end Cryptopals.SchoofConstructedFrobeniusWork
