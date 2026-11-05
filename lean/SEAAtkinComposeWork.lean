import SEAAtkinComposeCellWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual backward Horner traversal with retained reciprocal state.
The empty accumulator, every coefficient and the once-only reversed
iteration setup are included, without trimming the input coefficients. -/
namespace Cryptopals.SEAAtkinComposeWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork SchoofModularProductWork

noncomputable def run (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value : List Int) :
    List Int→Cache→SchoofBinaryPowerWork.Step (List Int) Cache
  | [],cache => ⟨[],cache,1⟩
  | coefficient::rest,cache =>
      let before := run host p initial value rest cache
      let current := SEAAtkinComposeCellWork.step host p initial before.value value coefficient before.state
      ⟨current.value,current.state,before.cost+current.cost+2⟩

noncomputable def compute (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int) (cache : Cache) :
    SchoofBinaryPowerWork.Step (List Int) Cache :=
  let result := run host p initial value coefficients cache
  {result with cost := result.cost+2*coefficients.length+3}

def budget (host : Bool) (height degree width count : Nat) : Nat :=
  count*(SEAAtkinComposeCellWork.budget host height degree width+2)+1+2*count+3

theorem budget_count_mono (host : Bool) (height degree width left right : Nat) (le : left≤right) :
    budget host height degree width left≤budget host height degree width right := by
  unfold budget
  gcongr

theorem value_bounded (host : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial value coefficients : List Int) (degree : initial.length≤width) (cache : Cache) :
    Bounded height width (run host p initial value coefficients cache).value := by
  cases coefficients with
  | nil =>
      change Bounded height width []
      exact ⟨Nat.zero_le _,by intro value member; cases member⟩
  | cons coefficient rest => exact SEAAtkinComposeCellWork.value_bounded host p height width within initial _ value degree coefficient _

theorem value_normalized (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int) (cache : Cache) :
    normalizeFieldArray p (compute host p initial value coefficients cache).value=(compute host p initial value coefficients cache).value := by
  cases coefficients with
  | nil => rfl
  | cons coefficient rest => exact SEAAtkinComposeCellWork.value_normalized host p initial _ value coefficient _

theorem value_length (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int) (cache : Cache) :
    (compute host p initial value coefficients cache).value.length ≤ initial.length := by
  cases coefficients with
  | nil => simp [compute,run]
  | cons coefficient rest => exact SEAAtkinComposeCellWork.value_length host p initial _ value coefficient _

theorem reciprocal_preserved (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int) (cache : Cache)
    (correct : Reciprocal p initial cache) : Reciprocal p initial (compute host p initial value coefficients cache).state := by
  induction coefficients generalizing cache with
  | nil => exact correct
  | cons coefficient rest ih => exact SEAAtkinComposeCellWork.reciprocal_preserved host p initial _ value coefficient _ (ih cache correct)

theorem run_closed (host : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial value coefficients : List Int) (valid : Canonical p initial) (degree : initial.length≤width) (positive : 0<width)
    (bounded : Bounded height width value) (cells : ∀ coefficient∈coefficients,coefficient.natAbs.size≤height)
    (cache : Cache) (cacheValid : StateBound p width cache) :
    Bounded height width (run host p initial value coefficients cache).value ∧
      StateBound p width (run host p initial value coefficients cache).state ∧
        (run host p initial value coefficients cache).cost≤coefficients.length*(SEAAtkinComposeCellWork.budget host height initial.length width+2)+1 := by
  induction coefficients generalizing cache with
  | nil =>
      change Bounded height width [] ∧ StateBound p width cache ∧
        1≤0*(SEAAtkinComposeCellWork.budget host height initial.length width+2)+1
      exact ⟨⟨Nat.zero_le _,by intro value member; cases member⟩,cacheValid,by simp⟩
  | cons coefficient rest ih =>
      let before := run host p initial value rest cache
      have previous := ih (fun coefficient member => cells coefficient (List.mem_cons_of_mem _ member)) cache cacheValid
      have current := SEAAtkinComposeCellWork.step_closed host p height width within initial before.value value valid degree positive
        coefficient previous.1 bounded (cells coefficient List.mem_cons_self) before.state previous.2.1
      refine ⟨current.1,current.2.1,?_⟩
      change before.cost+(SEAAtkinComposeCellWork.step host p initial before.value value coefficient before.state).cost+2≤_
      simp only [List.length_cons,Nat.add_mul,Nat.one_mul]
      have previousCost : before.cost≤rest.length*(SEAAtkinComposeCellWork.budget host height initial.length width+2)+1 := previous.2.2
      omega

theorem complete_cost (host : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial value coefficients : List Int) (valid : Canonical p initial) (degree : initial.length≤width) (positive : 0<width)
    (bounded : Bounded height width value) (cells : ∀ coefficient∈coefficients,coefficient.natAbs.size≤height)
    (cache : Cache) (cacheValid : StateBound p width cache) :
    (compute host p initial value coefficients cache).cost≤budget host height initial.length width coefficients.length := by
  have paid := (run_closed host p height width within initial value coefficients valid degree positive bounded cells cache cacheValid).2.2
  change (run host p initial value coefficients cache).cost+2*coefficients.length+3≤_
  unfold budget
  omega

theorem closed (host : Bool) (p height width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial value coefficients : List Int) (valid : Canonical p initial) (degree : initial.length≤width) (positive : 0<width)
    (bounded : Bounded height width value) (cells : ∀ coefficient∈coefficients,coefficient.natAbs.size≤height)
    (cache : Cache) (cacheValid : StateBound p width cache) :
    Bounded height width (compute host p initial value coefficients cache).value ∧
      StateBound p width (compute host p initial value coefficients cache).state ∧
        (compute host p initial value coefficients cache).cost≤budget host height initial.length width coefficients.length :=
  ⟨(run_closed host p height width within initial value coefficients valid degree positive bounded cells cache cacheValid).1,
   (run_closed host p height width within initial value coefficients valid degree positive bounded cells cache cacheValid).2.1,
   complete_cost host p height width within initial value coefficients valid degree positive bounded cells cache cacheValid⟩

end Cryptopals.SEAAtkinComposeWork
