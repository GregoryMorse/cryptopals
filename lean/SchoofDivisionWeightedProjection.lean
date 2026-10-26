import SchoofDivisionWeightedMemo
import SchoofDivisionPublicGuard

set_option autoImplicit false

/-! Public guard and output projections preserve source state and reached
work. The callback receives the proved guard condition, allowing all
preparation to stay behind the literal sign/parity/field checks. -/
namespace Cryptopals.SchoofDivisionWeightedProjection

open SchoofIntBridge SchoofTorsionRing SchoofMemoizedRecurrence

def guarded {V R : Type} (p : Nat) (index : Int) (cache : Cache V)
    (accept : ¬ SchoofDivisionPublicGuard.rejects p index → SchoofWeightedMemo.Report V R) :
    SchoofWeightedMemo.Report V R :=
  if bad : SchoofDivisionPublicGuard.rejects p index then
    ⟨none,cache,SchoofDivisionPublicGuard.cost p index,0⟩
  else
    let actual := accept bad
    ⟨actual.result,actual.cache,actual.arithmetic+SchoofDivisionPublicGuard.cost p index,actual.cacheWork⟩

theorem rejected_exact {V R : Type} (p : Nat) (index : Int) (cache : Cache V)
    (accept : ¬ SchoofDivisionPublicGuard.rejects p index → SchoofWeightedMemo.Report V R)
    (bad : SchoofDivisionPublicGuard.rejects p index) :
    guarded p index cache accept=⟨none,cache,SchoofDivisionPublicGuard.cost p index,0⟩ := by
  simp only [guarded,dite_eq_left bad]

theorem accepted_exact {V R : Type} (p : Nat) (index : Int) (cache : Cache V)
    (accept : ¬ SchoofDivisionPublicGuard.rejects p index → SchoofWeightedMemo.Report V R)
    (valid : ¬ SchoofDivisionPublicGuard.rejects p index) :
    guarded p index cache accept=
      ⟨(accept valid).result,(accept valid).cache,
        (accept valid).arithmetic+SchoofDivisionPublicGuard.cost p index,(accept valid).cacheWork⟩ := by
  simp only [guarded,dite_eq_right valid]

theorem accepted_total {V R : Type} (p : Nat) (index : Int) (cache : Cache V)
    (accept : ¬ SchoofDivisionPublicGuard.rejects p index → SchoofWeightedMemo.Report V R)
    (valid : ¬ SchoofDivisionPublicGuard.rejects p index) :
    SchoofWeightedMemoBounds.total (guarded p index cache accept)=
      SchoofWeightedMemoBounds.total (accept valid)+SchoofDivisionPublicGuard.cost p index := by
  rw [accepted_exact p index cache accept valid]
  unfold SchoofWeightedMemoBounds.total
  dsimp only
  omega

def projectTagged (report : SchoofWeightedMemo.Report SchoofDivisionMemo.Value SchoofDivisionMemo.Value) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value (List Int) :=
  ⟨report.result.bind (fun value => if value.usesY then none else some value.coefficient),report.cache,
    report.arithmetic+(if report.result.isSome then 64 else 0),report.cacheWork⟩

theorem tagged_projection (report : SchoofWeightedMemo.Report SchoofDivisionMemo.Value SchoofDivisionMemo.Value)
    (value : SchoofDivisionMemo.Value) (returned : report.result=some value)
    (noY : value.usesY=false) :
    (projectTagged report).result=some value.coefficient ∧
      (projectTagged report).cache=report.cache ∧
      SchoofWeightedMemoBounds.total (projectTagged report)=SchoofWeightedMemoBounds.total report+64 := by
  refine ⟨?_,rfl,?_⟩
  · simp only [projectTagged,returned,Option.bind_some,noY,Bool.false_eq_true,↓reduceIte]
  · simp only [projectTagged,returned,Option.isSome_some,↓reduceIte,SchoofWeightedMemoBounds.total]
    omega

def normalizeResult (p : Nat) (report : SchoofWeightedMemo.Report (List Int) (List Int)) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  ⟨report.result.map (normalizeFieldArray p),report.cache,
    report.arithmetic+(report.result.map (SchoofDivisionPrimitiveWork.normalizeCost p)).getD 0,report.cacheWork⟩

theorem normalization_projection (p : Nat) (report : SchoofWeightedMemo.Report (List Int) (List Int))
    (value : List Int) (returned : report.result=some value) :
    (normalizeResult p report).result=some (normalizeFieldArray p value) ∧
      (normalizeResult p report).cache=report.cache ∧
      SchoofWeightedMemoBounds.total (normalizeResult p report)=
        SchoofWeightedMemoBounds.total report+SchoofDivisionPrimitiveWork.normalizeCost p value := by
  refine ⟨?_,rfl,?_⟩
  · simp only [normalizeResult,returned,Option.map_some]
  · simp only [normalizeResult,returned,Option.map_some,Option.getD_some,SchoofWeightedMemoBounds.total]
    omega

theorem tagged_spec_no_y (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2:ZMod p)*(half:ZMod p)=1) (n : Nat) (positive : 0 < n) (odd : n%2=1) :
    (SchoofDivisionMemo.spec p a b half halfLaw n).usesY=false := by
  obtain ⟨answer,returned,meaning⟩ := SchoofDivisionSource.psiFuel_correct p a b half halfLaw n (n+1) positive (by omega)
  rw [SchoofDivisionMemo.spec_returned p a b half halfLaw n (n+1) (by omega)] at returned
  cases Option.some.inj returned
  have notEven : ¬ Even (n:Int) := by
    intro even
    obtain ⟨k,equation⟩ := even
    omega
  have flag := congrArg Tagged.usesY meaning
  simpa only [castTagged,classicalTagged,ite_eq_right notEven] using flag

theorem tagged_spec_meaning (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2:ZMod p)*(half:ZMod p)=1) (n : Nat) (positive : 0 < n) (odd : n%2=1) :
    fromCoefficients (castCoefficients p (SchoofDivisionMemo.spec p a b half halfLaw n).coefficient)=
      (shortCurve (a:ZMod p) (b:ZMod p)).preΨ (n:Int) := by
  obtain ⟨answer,returned,meaning⟩ := SchoofDivisionSource.psiFuel_correct p a b half halfLaw n (n+1) positive (by omega)
  rw [SchoofDivisionMemo.spec_returned p a b half halfLaw n (n+1) (by omega)] at returned
  cases Option.some.inj returned
  have notEven : ¬ Even (n:Int) := by
    intro even
    obtain ⟨k,equation⟩ := even
    omega
  have coefficient := congrArg Tagged.coefficient meaning
  simpa only [castTagged,classicalTagged,ite_eq_right notEven] using coefficient

theorem free_spec_canonical (p : Nat) (large : 3 < p) (a b : Int) (n : Nat) :
    normalizeFieldArray p (SchoofDivisionFreeMemo.spec p a b n)=SchoofDivisionFreeMemo.spec p a b n :=
  SchoofDivisionMemoBounds.free_returned_canonical p large a b (n+1) n _
    (SchoofDivisionFreeMemo.spec_returned p a b n (n+1) (by omega))

end Cryptopals.SchoofDivisionWeightedProjection
