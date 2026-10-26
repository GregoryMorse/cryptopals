import SchoofPreparedInitializationWork

set_option autoImplicit false

/-! Complete signed Frobenius entry: even rejection, negative-odd X read
before the inner power rejects, and the accepted natural call. Rejection
costs and unchanged cache state are derived, not silently discarded. -/
namespace Cryptopals.SchoofSignedFrobeniusEntryWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork SchoofFixedCanonicalArrays
open SchoofCubicCacheWork SchoofPreparationPrimitivesWork SchoofFrobeniusWork

abbrev Report := SchoofBinaryPowerWork.Step (Option Images) State

def parityCost (field : Int) : Nat := SchoofSchoolbookWork.charge field 2+3

def execute (csharp : Bool) (p : Nat) (field : Int) (initial cubic storedX : List Int)
    (root : Option (List Int)) (state : State) : Report :=
  if field%2=0 then ⟨none,state,parityCost field⟩
  else if field < 0 then
    let x := xRead csharp p initial storedX state
    ⟨none,x.state,parityCost field+x.cost+SchoofSchoolbookWork.charge field 0+2⟩
  else
    let actual := SchoofFrobeniusWork.execute csharp p field.toNat initial cubic storedX root state
    ⟨some actual.value,actual.state,actual.cost⟩

theorem even_exact (csharp : Bool) (p : Nat) (field : Int) (even : field%2=0) (initial cubic storedX : List Int)
    (root : Option (List Int)) (state : State) :
    execute csharp p field initial cubic storedX root state=⟨none,state,parityCost field⟩ := by
  simp only [execute,even,↓reduceIte]

theorem negative_odd_exact (csharp : Bool) (p : Nat) (field : Int) (negative : field < 0) (odd : field%2=1)
    (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) :
    execute csharp p field initial cubic storedX root state=
      ⟨none,(xRead csharp p initial storedX state).state,
        parityCost field+(xRead csharp p initial storedX state).cost+SchoofSchoolbookWork.charge field 0+2⟩ := by
  simp only [execute,odd,show ¬(1:Int)=0 by decide,negative,↓reduceIte]

theorem accepted_exact (csharp : Bool) (p : Nat) (field : Int) (nonnegative : 0 ≤ field) (odd : field%2=1)
    (initial cubic storedX : List Int) (root : Option (List Int)) (state : State) :
    execute csharp p field initial cubic storedX root state=
      let actual := SchoofFrobeniusWork.execute csharp p field.toNat initial cubic storedX root state
      ⟨some actual.value,actual.state,actual.cost⟩ := by
  simp only [execute,odd,show ¬(1:Int)=0 by decide,show ¬field<0 by omega,↓reduceIte]

theorem accepted_iff (csharp : Bool) (p : Nat) (field : Int) (initial cubic storedX : List Int)
    (root : Option (List Int)) (state : State) :
    (execute csharp p field initial cubic storedX root state).value.isSome=true ↔ 0 ≤ field ∧ field%2=1 := by
  have lower := Int.emod_nonneg field (by decide : (2:Int)≠0)
  have upper := Int.emod_lt_of_pos field (by decide : (0:Int)<2)
  by_cases even : field%2=0
  · rw [even_exact csharp p field even initial cubic storedX root state]
    constructor
    · intro impossible; cases impossible
    · intro conditions; omega
  · have odd : field%2=1 := by omega
    by_cases negative : field<0
    · rw [negative_odd_exact csharp p field negative odd initial cubic storedX root state]
      constructor
      · intro impossible; cases impossible
      · intro conditions; omega
    · rw [accepted_exact csharp p field (by omega) odd initial cubic storedX root state]
      constructor
      · intro _; exact ⟨by omega,odd⟩
      · intro _; rfl

theorem x_read_state (csharp : Bool) (p : Nat) (initial storedX : List Int) (state : State) :
    (xRead csharp p initial storedX state).state=state := by
  cases csharp
  · rfl
  · have cache := short_preserves_cache true p initial [0,1] state (by decide)
    have extensional : ∀ left right : State, left.cache=right.cache → left.cubic=right.cubic → left=right := by
      intro left right hc hf
      cases left
      cases right
      cases hc
      cases hf
      rfl
    exact extensional _ _ cache rfl

theorem rejected_state (csharp : Bool) (p : Nat) (field : Int) (initial cubic storedX : List Int)
    (root : Option (List Int)) (state : State) (rejected : (execute csharp p field initial cubic storedX root state).value=none) :
    (execute csharp p field initial cubic storedX root state).state=state := by
  by_cases even : field%2=0
  · rw [even_exact csharp p field even initial cubic storedX root state]
  · have odd : field%2=1 := by
      have lower := Int.emod_nonneg field (by decide : (2:Int)≠0)
      have upper := Int.emod_lt_of_pos field (by decide : (0:Int)<2)
      omega
    by_cases negative : field<0
    · rw [negative_odd_exact csharp p field negative odd initial cubic storedX root state]
      exact x_read_state csharp p initial storedX state
    · rw [accepted_exact csharp p field (by omega) odd initial cubic storedX root state] at rejected
      cases rejected

theorem natural_bits (field : Int) (exponentBits : Nat) (nonnegative : 0 ≤ field) (within : field.natAbs.size ≤ exponentBits) :
    field.toNat.size ≤ exponentBits := by
  cases field with
  | ofNat value => exact within
  | negSucc value => omega

def rejectionBudget (height degree width exponentBits : Nat) : Nat :=
  reductionBudget height degree width+(exponentBits+3)^2+(exponentBits+1)^2+5

def budget (height degree width exponentBits : Nat) : Nat :=
  max (SchoofFrobeniusWork.budget height degree width exponentBits) (rejectionBudget height degree width exponentBits)

theorem rejected_cost_bound (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (field : Int) (fieldBound : field.natAbs.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (state : State) (valid : BoundedState p height width state)
    (rejected : (execute csharp p field initial cubic storedX root state).value=none) :
    (execute csharp p field initial cubic storedX root state).cost ≤ rejectionBudget height initial.length width exponentBits := by
  have parity := SchoofSubtractionRowWork.charge_of_sizes field 2 exponentBits 2 fieldBound (by decide)
  have sign := SchoofSubtractionRowWork.charge_of_sizes field 0 exponentBits 0 fieldBound (by decide)
  norm_num only [Nat.add_assoc] at parity sign
  have hx := x_read_closed csharp p height width oneLt within initial storedX initialValid degreeBound wide storedBound state valid
  have xc := hx.2.2
  by_cases even : field%2=0
  · rw [even_exact csharp p field even initial cubic storedX root state]
    change parityCost field ≤ _
    unfold parityCost rejectionBudget
    omega
  · have odd : field%2=1 := by
      have lower := Int.emod_nonneg field (by decide : (2:Int)≠0)
      have upper := Int.emod_lt_of_pos field (by decide : (0:Int)<2)
      omega
    by_cases negative : field<0
    · rw [negative_odd_exact csharp p field negative odd initial cubic storedX root state]
      change parityCost field+(xRead csharp p initial storedX state).cost+SchoofSchoolbookWork.charge field 0+2 ≤ _
      unfold parityCost rejectionBudget
      omega
    · rw [accepted_exact csharp p field (by omega) odd initial cubic storedX root state] at rejected
      cases rejected

theorem cost_potential (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (field : Int) (fieldBound : field.natAbs.size ≤ exponentBits) (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    (execute csharp p field initial cubic storedX root state).cost+
        potential height initial.length width (execute csharp p field initial cubic storedX root state).state ≤
      budget height initial.length width exponentBits+potential height initial.length width state := by
  by_cases rejected : (execute csharp p field initial cubic storedX root state).value=none
  · have cost := rejected_cost_bound csharp p height width exponentBits oneLt within field fieldBound initial cubic storedX initialValid degreeBound wide storedBound root state valid rejected
    rw [rejected_state csharp p field initial cubic storedX root state rejected]
    exact Nat.add_le_add_right (cost.trans (Nat.le_max_right _ _)) _
  · have someValue : (execute csharp p field initial cubic storedX root state).value.isSome=true := by
      cases h : (execute csharp p field initial cubic storedX root state).value with
      | none => exact False.elim (rejected h)
      | some value => rfl
    have accepted := (accepted_iff csharp p field initial cubic storedX root state).mp someValue
    have actual := SchoofFrobeniusWork.cost_potential csharp p field.toNat height width exponentBits oneLt within
      (natural_bits field exponentBits accepted.1 fieldBound) initial cubic storedX initialValid degreeBound wide cubicBound storedBound root rootBound state valid
    rw [accepted_exact csharp p field accepted.1 accepted.2 initial cubic storedX root state]
    exact actual.trans (Nat.add_le_add_right (Nat.le_max_left _ _) _)

theorem state_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int) (initial cubic storedX : List Int)
    (initialValid : Canonical p initial) (root : Option (List Int)) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute csharp p field initial cubic storedX root state).state := by
  by_cases rejected : (execute csharp p field initial cubic storedX root state).value=none
  · rw [rejected_state csharp p field initial cubic storedX root state rejected]
    exact correct
  · have someValue : (execute csharp p field initial cubic storedX root state).value.isSome=true := by
      cases h : (execute csharp p field initial cubic storedX root state).value with
      | none => exact False.elim (rejected h)
      | some value => rfl
    have accepted := (accepted_iff csharp p field initial cubic storedX root state).mp someValue
    rw [accepted_exact csharp p field accepted.1 accepted.2 initial cubic storedX root state]
    exact SchoofFrobeniusWork.state_correct csharp p field.toNat initial cubic storedX initialValid root state correct

theorem accepted_meaning (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (field : Int)
    (nonnegative : 0 ≤ field) (odd : field%2=1) {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (initial cubic storedX : List Int) (initialValid : Canonical p initial)
    (storedCorrect : csharp=false → storedX=SchoofCubicCacheWork.manual p initial [0,1])
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int)) (rootReady : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (curve : y*y=SchoofPairPowerMeaning.polyAt p hom x cubic) (state : State) (correct : Correct p initial cubic state) :
    ∃ images, (execute csharp p field initial cubic storedX root state).value=some images ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.1=⟨x^field.toNat,y^field.toNat,1⟩ ∧
      SchoofFrobeniusWorkMeaning.evaluatePoint p hom x y images.2=⟨(x^field.toNat)^field.toNat,(y^field.toNat)^field.toNat,1⟩ := by
  have naturalOdd : field.toNat%2=1 := by
    cases field with
    | ofNat value => omega
    | negSucc value => omega
  rw [accepted_exact csharp p field nonnegative odd initial cubic storedX root state]
  exact ⟨_,rfl,SchoofFrobeniusWorkMeaning.execute_meaning csharp p field.toNat hom x y initial cubic storedX
    initialValid storedCorrect modulusRoot root rootReady rootMeaning naturalOdd curve state correct⟩

end Cryptopals.SchoofSignedFrobeniusEntryWork
