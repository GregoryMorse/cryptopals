import SEACoefficientRowsWork

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Complete ODE array loop with once-only rows and retained failures.
The functional arrays retain all zero future cells used by the cubic sum.
Its cost bound is derived from precision, field size and original signed
curve-parameter heights, without a successful execution as a premise. -/
namespace Cryptopals.SEACoefficientOdeLoopWork

attribute [local irreducible] SEACoefficientRowsWork.odeBudget
attribute [local irreducible] SEACoefficientRowPrograms.compute
attribute [local irreducible] SEACoefficientRowsWork.ode

structure Frame where
  unit : Nat → Int
  differential : Nat → Int

def Within (p : Nat) (state : Frame) : Prop :=
  SEACoefficientSums.Within p.size state.unit ∧ SEACoefficientSums.Within p.size state.differential

def initial : Frame := ⟨fun i => if i=0 then 1 else 0,fun i => if i=0 then -1 else 0⟩

def write (state : Frame) (n : Nat) (answer : SEAHeightProgram.Environment) : Frame :=
  ⟨Function.update state.unit n (answer 16),Function.update state.differential n (answer 19)⟩

def step (csharp : Bool) (p n : Nat) (a b : Int) (state : Frame) : SEAWorkResult.Result Frame :=
  let done := SEACoefficientRowsWork.ode csharp p n a b state.unit state.differential
  ⟨done.value.map (write state n),done.work+4⟩

def run (csharp : Bool) (p : Nat) (a b : Int) : Nat → SEAWorkResult.Result Frame
  | 0 => SEAWorkResult.pure initial
  | m+1 => SEAWorkResult.bind (run csharp p a b m) (step csharp p (m+2) a b)

def budget (p parameterBits precision count : Nat) : Nat :=
  count*(SEACoefficientRowsWork.odeBudget p parameterBits (precision+1)+5)

theorem initial_within (p : Nat) (positive : 0<p) : Within p initial := by
  have one : (1 : Nat).size ≤ p.size := Nat.size_le_size positive
  constructor <;> intro i <;> dsimp only [initial] <;> split_ifs <;>
    norm_num only [Int.natAbs_one,Int.natAbs_neg,Nat.size_zero,Int.natAbs_zero] <;> omega

theorem update_within (bits : Nat) (cells : Nat → Int) (bounded : SEACoefficientSums.Within bits cells)
    (n : Nat) (value : Int) (fits : value.natAbs.size ≤ bits) :
    SEACoefficientSums.Within bits (Function.update cells n value) := by
  intro i
  by_cases same : i=n
  · subst i; simpa only [Function.update_self] using fits
  · simpa only [Function.update_of_ne same] using bounded i

theorem step_bounded (csharp : Bool) (p parameterBits precision n : Nat) (positive : 0<p)
    (fits : n ≤ precision+1) (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (state : Frame) (valid : Within p state) :
    SEAWorkResult.Bounded (Within p) (SEACoefficientRowsWork.odeBudget p parameterBits (precision+1)+4)
      (step csharp p n a b state) := by
  have cost := SEACoefficientRowsWork.ode_complete_cost csharp p parameterBits (precision+1) n
    positive fits a b ha hb state.unit state.differential valid.1 valid.2
  refine ⟨Nat.add_le_add_right cost 4,?_⟩
  intro answer returned
  dsimp only [step] at returned
  cases found : (SEACoefficientRowsWork.ode csharp p n a b state.unit state.differential).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some cells =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    have canonical := SEACoefficientRowsWork.ode_output_canonical csharp p n positive a b
      state.unit state.differential cells found
    have u := SchoofCrtStepWork.canonical_bits (cells 16) p p.size
      (canonical 16 (by simp [SEACoefficientRowPrograms.outputs])) (Nat.le_refl _)
    have d := SchoofCrtStepWork.canonical_bits (cells 19) p p.size
      (canonical 19 (by simp [SEACoefficientRowPrograms.outputs])) (Nat.le_refl _)
    rw [← returned]
    exact ⟨update_within _ _ valid.1 n _ u,update_within _ _ valid.2 n _ d⟩

theorem complete_bounded (csharp : Bool) (p parameterBits precision count : Nat) (positive : 0<p)
    (fits : count ≤ precision) (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Within p) (budget p parameterBits precision count) (run csharp p a b count) := by
  induction count with
  | zero =>
    simpa only [run,budget,Nat.zero_mul] using SEAWorkResult.pure_bounded _ initial (initial_within p positive)
  | succ count ih =>
    have before := ih (show count ≤ precision by omega)
    have composed := SEAWorkResult.bind_bounded (Within p) (Within p) (budget p parameterBits precision count)
      (SEACoefficientRowsWork.odeBudget p parameterBits (precision+1)+4)
      (run csharp p a b count) (step csharp p (count+2) a b) before
      (fun state valid => step_bounded csharp p parameterBits precision (count+2) positive (by omega) a b ha hb state valid)
    change SEAWorkResult.Bounded (Within p) (budget p parameterBits precision (count+1))
      (SEAWorkResult.bind (run csharp p a b count) (step csharp p (count+2) a b))
    apply SEAWorkResult.bounded_mono _ _ _ _ composed
    simp only [budget,Nat.add_mul,Nat.one_mul]
    omega

theorem complete_cost (csharp : Bool) (p parameterBits precision : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    (run csharp p a b precision).work ≤ budget p parameterBits precision precision :=
  (complete_bounded csharp p parameterBits precision precision positive (Nat.le_refl _) a b ha hb).1

theorem returned_within (csharp : Bool) (p parameterBits precision count : Nat) (positive : 0<p)
    (fits : count ≤ precision) (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (answer : Frame) (returned : (run csharp p a b count).value=some answer) : Within p answer :=
  (complete_bounded csharp p parameterBits precision count positive fits a b ha hb).2 answer returned

theorem failed_prefix_kept (csharp : Bool) (p : Nat) (a b : Int) (count : Nat)
    (failed : (run csharp p a b count).value=none) :
    run csharp p a b (count+1)=⟨none,(run csharp p a b count).work+1⟩ :=
  SEAWorkResult.bind_failure _ _ failed

theorem step_keeps_work (csharp : Bool) (p : Nat) (a b : Int) (count : Nat) :
    (run csharp p a b count).work < (run csharp p a b (count+1)).work :=
  SEAWorkResult.bind_keeps_work _ _

end Cryptopals.SEACoefficientOdeLoopWork
