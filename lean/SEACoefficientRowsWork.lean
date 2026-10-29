import SEACoefficientRowPrograms
import SEACoefficientSumValues

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Original-input budgets for the complete coefficient rows. Raw a/b
parameters may be signed and larger than the field modulus. The two ODE
sums are computed before its division; every prefix is retained on failure.
This file does not yet compose the mutable-array loops or kernel extraction. -/
namespace Cryptopals.SEACoefficientRowsWork

open SchoofCrtStepWork

def frame (x0 x1 x2 x3 x4 x5 : Int) : SEAHeightProgram.Environment := fun i =>
  if i=0 then x0 else if i=1 then x1 else if i=2 then x2 else
    if i=3 then x3 else if i=4 then x4 else if i=5 then x5 else 0

def inputBits (p parameterBits capacity : Nat) : Nat :=
  parameterBits+3*p.size+((capacity+1)^2).size+capacity.size+5

def seedFrame (parameter : Int) := frame parameter 0 0 0 0 0
def directFrame (k : Nat) (cells : Nat → Int) :=
  frame (SEACoefficientSums.direct k cells).value 0 0 0 0 k
def odeFrame (a b : Int) (n : Nat) (unit differential : Nat → Int) :=
  frame (SEACoefficientSums.square n differential).value (SEACoefficientSums.cube n unit).value
    a (unit (n-2)) (if n=3 then b else 0) n
def logFrame (ell k : Nat) (source target : Nat → Int) := frame ell (source k) (target k) 0 0 k
def expFrame (n : Nat) (logarithm coefficients : Nat → Int) :=
  frame (SEACoefficientSums.exponential n logarithm coefficients).value 0 0 0 0 n

theorem frame_within (bits : Nat) (x0 x1 x2 x3 x4 x5 : Int)
    (h0 : x0.natAbs.size ≤ bits) (h1 : x1.natAbs.size ≤ bits) (h2 : x2.natAbs.size ≤ bits)
    (h3 : x3.natAbs.size ≤ bits) (h4 : x4.natAbs.size ≤ bits) (h5 : x5.natAbs.size ≤ bits) :
    SEAHeightProgram.Within (fun _ => bits) (frame x0 x1 x2 x3 x4 x5) := by
  intro i
  dsimp only [frame]
  split_ifs <;> simp_all

theorem seed_frame_within (p parameterBits capacity : Nat) (parameter : Int)
    (bounded : parameter.natAbs.size ≤ parameterBits) :
    SEAHeightProgram.Within (fun _ => inputBits p parameterBits capacity) (seedFrame parameter) := by
  apply frame_within <;> (try simp only [Int.natAbs_zero,Nat.size_zero]) <;> unfold inputBits <;> omega

theorem direct_frame_within (p parameterBits capacity k : Nat) (fits : k ≤ capacity)
    (cells : Nat → Int) (bounded : SEACoefficientSums.Within p.size cells) :
    SEAHeightProgram.Within (fun _ => inputBits p parameterBits capacity) (directFrame k cells) := by
  have sumBits := SEACoefficientSums.direct_bits k p.size capacity fits cells bounded
  have index := Nat.size_le_size fits
  apply frame_within <;> (try simp only [Int.natAbs_zero,Nat.size_zero,Int.natAbs_natCast]) <;> unfold inputBits <;> omega

theorem ode_frame_within (p parameterBits capacity n : Nat) (fits : n ≤ capacity)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (unit differential : Nat → Int) (hu : SEACoefficientSums.Within p.size unit)
    (hd : SEACoefficientSums.Within p.size differential) :
    SEAHeightProgram.Within (fun _ => inputBits p parameterBits capacity) (odeFrame a b n unit differential) := by
  have left := SEACoefficientSums.square_bits n p.size capacity fits differential hd
  have right := SEACoefficientSums.cube_bits n p.size capacity fits unit hu
  have previous := hu (n-2)
  have selected : (if n=3 then b else (0 : Int)).natAbs.size ≤ parameterBits := by
    split_ifs <;> simp_all
  have index := Nat.size_le_size fits
  apply frame_within <;> (try simp only [Int.natAbs_natCast]) <;> unfold inputBits <;> omega

theorem log_frame_within (p parameterBits capacity ell k : Nat) (level : ell ≤ capacity) (fits : k ≤ capacity)
    (source target : Nat → Int) (hs : SEACoefficientSums.Within p.size source)
    (ht : SEACoefficientSums.Within p.size target) :
    SEAHeightProgram.Within (fun _ => inputBits p parameterBits capacity) (logFrame ell k source target) := by
  have levelBits := Nat.size_le_size level
  have index := Nat.size_le_size fits
  have left := hs k
  have right := ht k
  apply frame_within <;> (try simp only [Int.natAbs_zero,Nat.size_zero,Int.natAbs_natCast]) <;> unfold inputBits <;> omega

def expInputBits (p parameterBits capacity : Nat) : Nat := inputBits p parameterBits capacity+3*capacity.size

theorem exp_frame_within (p parameterBits capacity n : Nat) (fits : n ≤ capacity)
    (logarithm coefficients : Nat → Int) (hl : SEACoefficientSums.Within p.size logarithm)
    (hc : SEACoefficientSums.Within p.size coefficients) :
    SEAHeightProgram.Within (fun _ => expInputBits p parameterBits capacity) (expFrame n logarithm coefficients) := by
  have sumBits := SEACoefficientSums.exp_bits n p.size capacity fits logarithm coefficients hl hc
  have index := Nat.size_le_size fits
  apply frame_within <;> (try simp only [Int.natAbs_zero,Nat.size_zero,Int.natAbs_natCast]) <;>
    unfold expInputBits inputBits <;> omega

def seed (csharp : Bool) (p denominator : Nat) (parameter : Int) : SEAWorkResult.Result SEAHeightProgram.Environment :=
  let done := SEACoefficientRowPrograms.compute csharp p (.seed denominator) (seedFrame parameter) ()
  ⟨done.value,done.cost⟩

def direct (csharp : Bool) (p k : Nat) (cells : Nat → Int) : SEAWorkResult.Result SEAHeightProgram.Environment :=
  let sum := SEACoefficientSums.direct k cells
  let done := SEACoefficientRowPrograms.compute csharp p .direct (frame sum.value 0 0 0 0 k) ()
  ⟨done.value,sum.work+done.cost+4⟩

def ode (csharp : Bool) (p n : Nat) (a b : Int) (unit differential : Nat → Int) :
    SEAWorkResult.Result SEAHeightProgram.Environment :=
  let left := SEACoefficientSums.square n differential
  let right := SEACoefficientSums.cube n unit
  let done := SEACoefficientRowPrograms.compute csharp p .ode
    (frame left.value right.value a (unit (n-2)) (if n=3 then b else 0) n) ()
  ⟨done.value,left.work+right.work+charge n 3+done.cost+8⟩

def logarithm (csharp : Bool) (p ell k : Nat) (source target : Nat → Int) : SEAWorkResult.Result SEAHeightProgram.Environment :=
  let done := SEACoefficientRowPrograms.compute csharp p .logarithm (logFrame ell k source target) ()
  ⟨done.value,done.cost+4⟩

def exponential (csharp : Bool) (p n : Nat) (logarithm coefficients : Nat → Int) :
    SEAWorkResult.Result SEAHeightProgram.Environment :=
  let sum := SEACoefficientSums.exponential n logarithm coefficients
  let done := SEACoefficientRowPrograms.compute csharp p .exponential (frame sum.value 0 0 0 0 n) ()
  ⟨done.value,sum.work+done.cost+4⟩

def pairBudget (p capacity : Nat) : Nat :=
  capacity*SEASeriesDotWork.stepBudget (2*p.size+capacity.size)+1
def cubeBudget (p capacity : Nat) : Nat :=
  (capacity+1)^2*SEAUnreducedTripleWork.stepBudget (3*p.size+((capacity+1)^2).size)+1
def expSumBudget (p capacity : Nat) : Nat :=
  capacity*SEAUnreducedTripleWork.stepBudget (3*(p.size+capacity.size)+capacity.size)+1
def seedBudget (p parameterBits capacity denominator : Nat) : Nat :=
  SEACoefficientRowPrograms.budget p (inputBits p parameterBits capacity) (.seed denominator)
def directBudget (p parameterBits capacity : Nat) : Nat :=
  pairBudget p capacity+SEACoefficientRowPrograms.budget p (inputBits p parameterBits capacity) .direct+4
def odeBudget (p parameterBits capacity : Nat) : Nat :=
  pairBudget p capacity+cubeBudget p capacity+(2*(capacity.size+2)+1)^2+
    SEACoefficientRowPrograms.budget p (inputBits p parameterBits capacity) .ode+8
def logBudget (p parameterBits capacity : Nat) : Nat :=
  SEACoefficientRowPrograms.budget p (inputBits p parameterBits capacity) .logarithm+4
def expBudget (p parameterBits capacity : Nat) : Nat :=
  expSumBudget p capacity+SEACoefficientRowPrograms.budget p (expInputBits p parameterBits capacity) .exponential+4

theorem seed_complete_cost (csharp : Bool) (p parameterBits capacity denominator : Nat) (positive : 0<p)
    (parameter : Int) (bounded : parameter.natAbs.size ≤ parameterBits) :
    (seed csharp p denominator parameter).work ≤ seedBudget p parameterBits capacity denominator :=
  (SEACoefficientRowPrograms.complete_bounded csharp p _ positive (.seed denominator) _
    (seed_frame_within p parameterBits capacity parameter bounded)).1 () True.intro

theorem direct_complete_cost (csharp : Bool) (p parameterBits capacity k : Nat) (positive : 0<p) (fits : k ≤ capacity)
    (cells : Nat → Int) (bounded : SEACoefficientSums.Within p.size cells) :
    (direct csharp p k cells).work ≤ directBudget p parameterBits capacity := by
  have frontCost := SEACoefficientSums.direct_cost k p.size capacity fits cells bounded
  have body := (SEACoefficientRowPrograms.complete_bounded csharp p _ positive .direct _
    (direct_frame_within p parameterBits capacity k fits cells bounded)).1 () True.intro
  dsimp only [directFrame] at body
  change (SEACoefficientSums.direct k cells).work+_+4 ≤ _
  unfold directBudget pairBudget
  omega

theorem ode_complete_cost (csharp : Bool) (p parameterBits capacity n : Nat) (positive : 0<p) (fits : n ≤ capacity)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (unit differential : Nat → Int) (hu : SEACoefficientSums.Within p.size unit)
    (hd : SEACoefficientSums.Within p.size differential) :
    (ode csharp p n a b unit differential).work ≤ odeBudget p parameterBits capacity := by
  have left := SEACoefficientSums.square_cost n p.size capacity fits differential hd
  have right := SEACoefficientSums.cube_cost n p.size capacity fits unit hu
  have check := charge_bound n 3 (capacity.size+2)
    (by simpa only [Int.natAbs_natCast] using (Nat.size_le_size fits).trans (by omega : capacity.size ≤ capacity.size+2))
    (by
      change (3 : Nat).size ≤ capacity.size+2
      have exactSize : (3 : Nat).size=2 := by decide
      omega)
  have body := (SEACoefficientRowPrograms.complete_bounded csharp p _ positive .ode _
    (ode_frame_within p parameterBits capacity n fits a b ha hb unit differential hu hd)).1 () True.intro
  dsimp only [odeFrame] at body
  change (SEACoefficientSums.square n differential).work+(SEACoefficientSums.cube n unit).work+charge n 3+_+8 ≤ _
  unfold odeBudget pairBudget cubeBudget
  omega

theorem log_complete_cost (csharp : Bool) (p parameterBits capacity ell k : Nat) (positive : 0<p)
    (level : ell ≤ capacity) (fits : k ≤ capacity) (source target : Nat → Int)
    (hs : SEACoefficientSums.Within p.size source) (ht : SEACoefficientSums.Within p.size target) :
    (logarithm csharp p ell k source target).work ≤ logBudget p parameterBits capacity := by
  have body := (SEACoefficientRowPrograms.complete_bounded csharp p _ positive .logarithm _
    (log_frame_within p parameterBits capacity ell k level fits source target hs ht)).1 () True.intro
  exact Nat.add_le_add_right body 4

theorem exp_complete_cost (csharp : Bool) (p parameterBits capacity n : Nat) (positive : 0<p) (fits : n ≤ capacity)
    (logarithm coefficients : Nat → Int) (hl : SEACoefficientSums.Within p.size logarithm)
    (hc : SEACoefficientSums.Within p.size coefficients) :
    (exponential csharp p n logarithm coefficients).work ≤ expBudget p parameterBits capacity := by
  have frontCost := SEACoefficientSums.exp_cost n p.size capacity fits logarithm coefficients hl hc
  have body := (SEACoefficientRowPrograms.complete_bounded csharp p _ positive .exponential _
    (exp_frame_within p parameterBits capacity n fits logarithm coefficients hl hc)).1 () True.intro
  dsimp only [expFrame] at body
  change (SEACoefficientSums.exponential n logarithm coefficients).work+_+4 ≤ _
  unfold expBudget expSumBudget
  omega

attribute [local irreducible] SEACoefficientRowPrograms.compute

theorem direct_value (csharp : Bool) (p k : Nat) (cells : Nat → Int) :
    (direct csharp p k cells).value =
      (SEACoefficientRowPrograms.compute csharp p .direct (directFrame k cells) ()).value := by
  unfold direct
  change (SEACoefficientRowPrograms.compute csharp p .direct
    (frame (SEACoefficientSums.direct k cells).value 0 0 0 0 k) ()).value = _
  have inputs : frame (SEACoefficientSums.direct k cells).value 0 0 0 0 k = directFrame k cells := rfl
  exact congrArg (fun input => (SEACoefficientRowPrograms.compute csharp p .direct input ()).value) inputs

theorem ode_value (csharp : Bool) (p n : Nat) (a b : Int) (unit differential : Nat → Int) :
    (ode csharp p n a b unit differential).value =
      (SEACoefficientRowPrograms.compute csharp p .ode (odeFrame a b n unit differential) ()).value := by
  unfold ode
  change (SEACoefficientRowPrograms.compute csharp p .ode
    (frame (SEACoefficientSums.square n differential).value (SEACoefficientSums.cube n unit).value
      a (unit (n-2)) (if n=3 then b else 0) n) ()).value = _
  have inputs : frame (SEACoefficientSums.square n differential).value (SEACoefficientSums.cube n unit).value
      a (unit (n-2)) (if n=3 then b else 0) n = odeFrame a b n unit differential := rfl
  exact congrArg (fun input => (SEACoefficientRowPrograms.compute csharp p .ode input ()).value) inputs

theorem exp_value (csharp : Bool) (p n : Nat) (logarithm coefficients : Nat → Int) :
    (exponential csharp p n logarithm coefficients).value =
      (SEACoefficientRowPrograms.compute csharp p .exponential (expFrame n logarithm coefficients) ()).value := by
  unfold exponential
  change (SEACoefficientRowPrograms.compute csharp p .exponential
    (frame (SEACoefficientSums.exponential n logarithm coefficients).value 0 0 0 0 n) ()).value = _
  have inputs : frame (SEACoefficientSums.exponential n logarithm coefficients).value 0 0 0 0 n =
      expFrame n logarithm coefficients := rfl
  exact congrArg (fun input => (SEACoefficientRowPrograms.compute csharp p .exponential input ()).value) inputs

theorem ode_output_canonical (csharp : Bool) (p n : Nat) (positive : 0<p) (a b : Int)
    (unit differential : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (ode csharp p n a b unit differential).value=some answer)
    (register : Nat) (member : register ∈ SEACoefficientRowPrograms.outputs .ode) :
    0 ≤ answer register ∧ answer register<p := by
  exact SEACoefficientRowPrograms.returned_canonical csharp p positive .ode
    (odeFrame a b n unit differential) answer ((ode_value csharp p n a b unit differential).symm.trans returned) register member

end Cryptopals.SEACoefficientRowsWork
