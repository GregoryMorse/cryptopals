import SEAElkiesRegularAttemptWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete parent root loop. Each failed candidate retains all
executed work; the first success stops immediately. The executed root
prefix derives at most two candidates, yielding an original-input bound
for every argument error, deferral, rejected attempt and successful return. -/
namespace Cryptopals.SEAElkiesParentLoopWork

open SEAWorkResult SEAEtaNewtonLayout

abbrev Value := SEAElkiesRegularAttemptWork.Value

noncomputable def loop (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready)) :
    List Int→Result Value
  | [] => ⟨none,1⟩
  | root::rest =>
      let attempted := SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root
      match attempted.value with
      | some value => ⟨some value,attempted.work+2⟩
      | none =>
          let later := loop csharp p ell a b integerRelation verification route ready before rest
          ⟨later.value,attempted.work+later.work+3⟩

attribute [local irreducible] SEAElkiesRegularAttemptWork.compute SEAElkiesRootPrefixWork.compute

theorem loop_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (roots : List Int) (subset : ∀ root∈roots,root∈ready.roots) :
    (loop csharp p ell a b integerRelation verification route ready before roots).work≤
      roots.length*(SEAElkiesRegularAttemptWork.budget csharp p ell a b integerRelation verification+3)+1 := by
  induction roots with
  | nil => simp [loop]
  | cons root rest ih =>
      have first := SEAElkiesRegularAttemptWork.complete_cost csharp p ell a b integerRelation verification route ready before root
        (subset root List.mem_cons_self)
      have later := ih (fun value member => subset value (List.mem_cons_of_mem root member))
      rw [loop]
      dsimp only
      cases (SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).value <;>
        dsimp only <;> simp only [List.length_cons,Nat.add_mul,Nat.one_mul] <;> omega

theorem first_success_stops (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (root : Int) (rest : List Int) (value : Value)
    (accepted : (SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).value=some value) :
    loop csharp p ell a b integerRelation verification route ready before (root::rest)=
      ⟨some value,(SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).work+2⟩ := by
  simp only [loop,accepted]

theorem all_rejected_work (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (roots : List Int)
    (rejected : ∀ root∈roots,(SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).value=none) :
    loop csharp p ell a b integerRelation verification route ready before roots=
      ⟨none,(roots.map (fun root => (SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).work)).sum+
        3*roots.length+1⟩ := by
  induction roots with
  | nil => simp [loop]
  | cons root rest ih =>
      have later := ih (fun value member => rejected value (List.mem_cons_of_mem root member))
      rw [loop,rejected root List.mem_cons_self]
      dsimp only
      rw [later]
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.mul_add,Nat.mul_one]
      congr 1
      omega

theorem loop_returned_witness (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (ready : SEAElkiesRootPrefixWork.Value)
    (before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready))
    (roots : List Int) (value : Value)
    (returned : (loop csharp p ell a b integerRelation verification route ready before roots).value=some value) :
    ∃ root∈roots,(SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).value=some value := by
  induction roots with
  | nil => simp only [loop] at returned; cases returned
  | cons root rest ih =>
      rw [loop] at returned
      dsimp only at returned
      cases found : (SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).value with
      | none =>
          rw [found] at returned
          obtain ⟨chosen,member,accepted⟩ := ih returned
          exact ⟨chosen,List.mem_cons_of_mem root member,accepted⟩
      | some answer =>
          rw [found] at returned
          exact ⟨root,List.mem_cons_self,found.trans (congrArg some (Option.some.inj returned))⟩

structure Report where
  result : Option (Option Value)
  work : Nat

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Report :=
  let before := SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route
  match returned : before.result with
  | none => ⟨none,before.work+1⟩
  | some none => ⟨some none,before.work+2⟩
  | some (some ready) =>
      let result := loop csharp p ell a b integerRelation verification route ready returned ready.roots
      ⟨some result.value,before.work+result.work+4⟩

noncomputable def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Nat :=
  SEAElkiesRootPrefixWork.budget csharp p ell a b integerRelation verification route+
    2*(SEAElkiesRegularAttemptWork.budget csharp p ell a b integerRelation verification+3)+5

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (compute csharp p ell a b integerRelation verification route).work≤budget csharp p ell a b integerRelation verification route := by
  have initial := SEAElkiesRootPrefixWork.complete_cost csharp p ell a b integerRelation verification route
  unfold compute
  dsimp only
  split
  · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega
  · rename_i ready before
    have body := loop_cost csharp p ell a b integerRelation verification route ready before ready.roots (fun _ member => member)
    have count := (SEAElkiesRootPrefixMeaning.returned_length csharp p ell a b integerRelation verification route ready before).1
    have scaled := Nat.mul_le_mul_right (SEAElkiesRegularAttemptWork.budget csharp p ell a b integerRelation verification+3) count
    dsimp only
    change (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).work+
      (loop csharp p ell a b integerRelation verification route ready before ready.roots).work+4≤_
    unfold budget
    omega

theorem returned_witness (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) (value : Value)
    (returned : (compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    ∃ ready,∃ before : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some ready),
      ∃ root∈ready.roots,(SEAElkiesRegularAttemptWork.compute csharp p ell a b integerRelation verification route ready before root).value=some value := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · cases returned
  · rename_i ready before
    have accepted := loop_returned_witness csharp p ell a b integerRelation verification route ready before ready.roots value (Option.some.inj returned)
    exact ⟨ready,before,accepted⟩

end Cryptopals.SEAElkiesParentLoopWork
